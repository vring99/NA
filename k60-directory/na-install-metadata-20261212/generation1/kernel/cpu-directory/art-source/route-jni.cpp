#include "../../json.hpp"
#include <jni.h>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <set>
#include <sstream>
#include <string>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

namespace {
using Json = nlohmann::ordered_json;
constexpr const char *cpu = "/sys/devices/system/cpu";
int native_root = -1, native_cpu0 = -1, retained_root = -1, original_filter = -1, original_nnp = -1;
Json original_value, original_protected;
std::string original_mounts, original_link;

/** Retain exact open and read errors so an inaccessible field cannot silently become a passing empty value. */
Json read_at(int root, const std::string &path) {
    const int file = openat(root, path.c_str(), O_RDONLY | O_CLOEXEC);
    if (file < 0) return Json{{"error", errno}};
    std::string result;
    char buffer[4096];
    ssize_t count;
    while ((count = read(file, buffer, sizeof(buffer))) > 0) result.append(buffer, static_cast<size_t>(count));
    const int error = count < 0 ? errno : 0;
    close(file);
    return Json{{"error", error}, {"bytes", result}};
}

/** Read a known process attribute and keep an empty result visible to the caller's baseline checks. */
std::string text_file(const char *path) {
    std::ifstream input(path);
    return std::string(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
}

/** Report Linux's own task start ticks rather than deriving them from wall time or a copied process identity. */
uint64_t own_start() {
    const auto raw = text_file("/proc/self/stat");
    const auto end = raw.rfind(')');
    if (end == std::string::npos) return 0;
    std::istringstream fields(raw.substr(end + 1));
    std::string part;
    for (unsigned field = 3; field <= 22; ++field) {
        if (!(fields >> part)) return 0;
        if (field == 22) return std::strtoull(part.c_str(), nullptr, 10);
    }
    return 0;
}

/** Enumerate a complete newly opened directory using this actual ART process's normal getdents path. */
Json entries(int root) {
    const int descriptor = openat(root, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (descriptor < 0) return Json{{"error", errno}};
    DIR *directory = fdopendir(descriptor);
    if (!directory) { const int error = errno; close(descriptor); return Json{{"error", error}}; }
    std::set<std::string> names;
    errno = 0;
    while (const auto entry = readdir(directory)) {
        if (std::string(entry->d_name) != "." && std::string(entry->d_name) != "..") names.insert(entry->d_name);
        errno = 0;
    }
    const int error = errno;
    closedir(directory);
    return Json{{"error", error}, {"names", names}};
}

/** Attach truthful ART identity and filter state to each report without granting capabilities or changing policy. */
Json identity() {
    return Json{{"pid", getpid()}, {"uid", getuid()}, {"gid", getgid()},
                {"start_ticks", own_start()}, {"selinux", text_file("/proc/self/attr/current")},
                {"abi_bits", sizeof(void *) * 8}, {"real_ART", true}, {"seccomp_used", false}};
}
}

/** Save the process's native baseline and already-owned descriptor number before any path route becomes active. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_sysfsfixture_NativeRoute_prepare(JNIEnv *environment, jclass, jint root) {
    Json result = identity();
    native_root = open(cpu, O_PATH | O_DIRECTORY | O_CLOEXEC);
    native_cpu0 = native_root >= 0 ? openat(native_root, "cpu0", O_PATH | O_DIRECTORY | O_CLOEXEC) : -1;
    original_value = read_at(native_root, "cpu0/cpu_capacity");
    original_protected = read_at(native_root, "cpu0/cpufreq/cpuinfo_cur_freq");
    original_mounts = text_file("/proc/self/mountinfo");
    original_filter = prctl(PR_GET_SECCOMP);
    original_nnp = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    char link[4096];
    const auto length = readlinkat(native_root, "cpu0/cpufreq", link, sizeof(link));
    original_link = length >= 0 ? std::string(link, static_cast<size_t>(length)) : "";
    const auto missing = read_at(native_root, "cpu255/topology/core_id");
    result["tree_fd"] = root;
    result["native_value"] = original_value;
    result["native_missing"] = missing;
    result["baseline_ready"] = native_root >= 0 && native_cpu0 >= 0 && result["start_ticks"] != 0 &&
        original_value["error"] == 0 && missing["error"] == ENOENT && !original_mounts.empty() &&
        !original_link.empty() && original_filter >= 0 && original_nnp >= 0;
    return environment->NewStringUTF(result.dump().c_str());
}

/** Exercise configured values, missing parents, native permissions and relative FDs through the actual CPU pathname. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_sysfsfixture_NativeRoute_routed(JNIEnv *environment, jclass, jint root) {
    Json result = identity();
    result["checks"] = Json::array();
    unsigned failures = 0;
    const auto check = [&](const char *name, bool passed, Json detail = Json::object()) {
        result["checks"].push_back(Json{{"name", name}, {"passed", passed}, {"detail", std::move(detail)}});
        if (!passed) ++failures;
    };
    const auto configured = Json{{"error", 0}, {"bytes", "route-k60\n"}};
    auto actual = read_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity");
    check("absolute CPU value", actual == configured, actual);
    actual = read_at(AT_FDCWD, std::string(cpu) + "/cpu255/topology/core_id");
    check("absolute missing native parent and value", actual == Json{{"error", 0}, {"bytes", "route-missing\n"}}, actual);
    actual = read_at(AT_FDCWD, std::string(cpu) + "/offline");
    check("absolute empty configured file", actual == Json{{"error", 0}, {"bytes", ""}}, actual);
    actual = read_at(AT_FDCWD, std::string(cpu) + "/cpu0/online");
    check("absolute configured denial", actual["error"] == EACCES, actual);
    actual = read_at(AT_FDCWD, std::string(cpu) + "/cpu0/topology/core_siblings_list");
    check("absolute configured absence", actual["error"] == ENOENT, actual);
    actual = read_at(native_root, "cpu0/cpu_capacity");
    check("new open relative to native CPU FD", actual == configured, actual);
    actual = read_at(native_cpu0, "cpu_capacity");
    check("new open relative to native nested FD", actual == configured, actual);
    retained_root = open(cpu, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    actual = read_at(retained_root, "cpu0/cpu_capacity");
    check("new open relative to routed CPU FD", retained_root >= 0 && actual == configured, actual);
    const auto expected_entries = entries(root), actual_entries = entries(retained_root);
    check("full configured and native directory enumeration",
          expected_entries["error"] == 0 && actual_entries == expected_entries, actual_entries);
    actual = read_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpufreq/cpuinfo_cur_freq");
    check("native source read permission preserved", actual == original_protected, actual);
    struct stat status{};
    const int stat_result = stat((std::string(cpu) + "/cpu255/topology/core_id").c_str(), &status);
    check("stat on missing native file", !stat_result && status.st_size == 14,
          Json{{"error", stat_result ? errno : 0}, {"size", status.st_size}});
    check("access on missing native file", !access((std::string(cpu) + "/cpu255/topology/core_id").c_str(), R_OK));
    char link[4096];
    const auto length = readlink((std::string(cpu) + "/cpu0/cpufreq").c_str(), link, sizeof(link));
    check("native readlink text preserved", length >= 0 && std::string(link, static_cast<size_t>(length)) == original_link);
    struct statfs filesystem{};
    const int fs_result = statfs(cpu, &filesystem);
    check("honest path filesystem metadata", !fs_result && filesystem.f_type == 0x4e414350,
          Json{{"error", fs_result ? errno : 0}, {"magic", filesystem.f_type}});
    check("mount table unchanged", !original_mounts.empty() && original_mounts == text_file("/proc/self/mountinfo"));
    check("existing filters unchanged", original_filter >= 0 && original_nnp >= 0 &&
          original_filter == prctl(PR_GET_SECCOMP) && original_nnp == prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    result["failures"] = failures;
    result["system_path_routed"] = true;
    return environment->NewStringUTF(result.dump().c_str());
}

/** Verify new pathname opens revert while previously opened honest snapshots retain their own generation. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_sysfsfixture_NativeRoute_revoked(JNIEnv *environment, jclass) {
    Json result = identity();
    const auto restored = read_at(AT_FDCWD, std::string(cpu) + "/cpu0/cpu_capacity");
    const auto retained = read_at(retained_root, "cpu0/cpu_capacity");
    const auto missing = read_at(AT_FDCWD, std::string(cpu) + "/cpu255/topology/core_id");
    const bool restored_ok = original_value["error"] == 0 && restored == original_value;
    const bool retained_ok = retained == Json{{"error", 0}, {"bytes", "route-k60\n"}};
    const bool missing_ok = missing["error"] == ENOENT;
    result["native_restored"] = restored_ok;
    result["retained_snapshot"] = retained_ok;
    result["missing_parent_restored"] = missing_ok;
    result["failures"] = static_cast<unsigned>(!restored_ok) + !retained_ok + !missing_ok;
    if (native_root >= 0) close(native_root);
    if (native_cpu0 >= 0) close(native_cpu0);
    if (retained_root >= 0) close(retained_root);
    native_root = native_cpu0 = retained_root = -1;
    return environment->NewStringUTF(result.dump().c_str());
}
