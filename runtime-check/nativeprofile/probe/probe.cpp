#include <jni.h>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/system_properties.h>

/** Read through the requested syscall path to detect libc-only interception. */
std::string cpu_read(bool direct) {
    int fd = direct ? syscall(SYS_openat, AT_FDCWD, "/proc/cpuinfo", O_RDONLY | O_CLOEXEC, 0) : open("/proc/cpuinfo", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return "error";
    std::string value;
    char buffer[4096];
    ssize_t count;
    while ((count = read(fd, buffer, sizeof(buffer))) > 0) value.append(buffer, count);
    close(fd);
    return value;
}

/** Extract CPU facts without throwing integer conversions. */
std::string cpu_summary(const char *prefix, const std::string &value) {
    auto hardware = value.find("Hardware");
    auto implementer = value.find("CPU implementer");
    const auto end = value.find('\n', implementer);
    return std::string(prefix) + "_bytes=" + std::to_string(value.size()) + " " + prefix + "_hardware=" +
        (hardware == std::string::npos ? "missing" : value.substr(hardware, value.find('\n', hardware) - hardware)) +
        " " + prefix + "_implementer=" + (implementer == std::string::npos ? "missing" : value.substr(implementer, end - implementer));
}

/** Compare the bionic getter and property callback for a single hardware or build source. */
std::string property_report(const char *key, const char *label) {
    char value[PROP_VALUE_MAX] = {};
    __system_property_get(key, value);
    std::string callback;
    const auto *property = __system_property_find(key);
    if (property) __system_property_read_callback(property, [](void *cookie, const char *, const char *value, uint32_t) {
        *static_cast<std::string *>(cookie) = value;
    }, &callback);
    return std::string("native_") + label + "=" + value + "\ncallback_" + label + "=" + callback + "\n";
}

/** Measure hardware properties, raw syscalls, file metadata, namespace mounts, and loaded module remnants. */
extern "C" JNIEXPORT jstring JNICALL Java_io_nativeprofile_probe_MainActivity_nativeReport(JNIEnv *env, jclass) {
    char model[PROP_VALUE_MAX] = {};
    __system_property_get("ro.product.model", model);
    std::string result = std::string("native_model=") + model + "\n";
    result += property_report("ro.soc.model", "soc");
    result += property_report("ro.soc.manufacturer", "soc_manufacturer");
    result += property_report("ro.board.platform", "platform");
    result += property_report("ro.build.fingerprint", "fingerprint");
    result += cpu_summary("libc", cpu_read(false)) + "\n" + cpu_summary("syscall", cpu_read(true));
    int fd = open("/proc/cpuinfo", O_RDONLY | O_CLOEXEC);
    struct stat stat{};
    struct statfs fs{};
    char path[64], link[512] = {};
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    ssize_t count = readlink(path, link, sizeof(link) - 1);
    if (count < 0) strcpy(link, "unreadable");
    fstat(fd, &stat); fstatfs(fd, &fs);
    char metadata[800];
    snprintf(metadata, sizeof(metadata), "\ncpu_fs=0x%lx cpu_size=%lld cpu_fd_path=%s", static_cast<unsigned long>(fs.f_type), static_cast<long long>(stat.st_size), link);
    result += metadata;
    if (fd >= 0) close(fd);
    const char *paths[] = {"/proc/self/mountinfo", "/proc/self/maps", "/proc/self/status"};
    const char *search[] = {" /proc/cpuinfo ", "native_profile", "Seccomp:"};
    for (size_t i = 0; i < 3; ++i) {
        FILE *file = fopen(paths[i], "re");
        int matches = 0;
        char line[2048];
        if (file) { while (fgets(line, sizeof(line), file)) if (strstr(line, search[i])) { ++matches; if (i == 2) result += std::string("\n") + line; } fclose(file); }
        result += "\n" + std::string(i == 0 ? "cpu_mounts=" : i == 1 ? "nativeprofile_maps=" : "status_matches=") + std::to_string(matches);
    }
    return env->NewStringUTF(result.c_str());
}
