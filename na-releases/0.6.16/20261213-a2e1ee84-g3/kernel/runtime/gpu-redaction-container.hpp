#pragma once
#include <android/dlext.h>
#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include "auth.hpp"
#include "gpu-redaction-api.hpp"
#include "gpu-redaction-binding.hpp"

namespace nativeprofile::gpu_redaction::container {
inline std::string prepared_path;
inline int preparation_error = 0;

/** Require a literal PackageManager native-library path for this ABI, excluding aliases and deleted files. */
inline bool image_path(const std::string &path) {
#if defined(__aarch64__)
    constexpr const char *suffix = "/lib/arm64/libnativeprofile_gpu_redaction.so";
#elif defined(__arm__)
    constexpr const char *suffix = "/lib/arm/libnativeprofile_gpu_redaction.so";
#else
#error Unsupported GPU redaction ABI
#endif
    return path.rfind("/data/app/", 0) == 0 && path.size() > strlen(suffix) &&
        path.compare(path.size() - strlen(suffix), strlen(suffix), suffix) == 0 &&
        path.find_first_of("\r\n") == std::string::npos && path.find('\0') == std::string::npos &&
        path.find("/../") == std::string::npos && path.find("/./") == std::string::npos &&
        path.find("//") == std::string::npos;
}

/** Read stable root-owned location metadata before specialization, without opening app-library bytes as zygote. */
inline bool read_location(int directory, std::string &path) {
    path.clear();
#if defined(__aarch64__)
    constexpr const char *record = "bin/.gpu-redaction-arm64.path";
#else
    constexpr const char *record = "bin/.gpu-redaction-armv7.path";
#endif
    const int fd = openat(directory, record, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat before{}, after{};
    bool valid = !fstat(fd, &before) && S_ISREG(before.st_mode) && before.st_uid == 0 &&
        !(before.st_mode & 0022) && before.st_size > 1 && before.st_size < 4096;
    if (valid) {
        path.resize(before.st_size);
        ssize_t count;
        do { count = pread(fd, path.data(), path.size(), 0); } while (count < 0 && errno == EINTR);
        valid = count == static_cast<ssize_t>(path.size()) && !fstat(fd, &after) &&
            before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
            before.st_size == after.st_size && before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
            before.st_mtim.tv_nsec == after.st_mtim.tv_nsec;
        if (valid && path.back() == '\n') path.pop_back();
        valid = valid && image_path(path);
    }
    const int saved_errno = errno;
    close(fd);
    if (!valid) path.clear();
    errno = saved_errno;
    return valid;
}

/** Consume metadata delivered by the existing authenticated root companion; never open root-private notes as zygote. */
inline bool prepare_location(bool enabled, const std::string &location) {
    prepared_path.clear();
    preparation_error = 0;
    if (!enabled) return true;
    if (location.size() >= 4096 || !image_path(location)) { preparation_error = EINVAL; return false; }
    prepared_path = location;
    return true;
}

/** Hash the exact immutable app-readable inode under the real app domain and retain that same descriptor for loading. */
inline int verified_image(const std::string &path) {
#if defined(__aarch64__)
    constexpr const char *digest = NATIVEPROFILE_GPU_REDACTION_ARM64_SHA256;
#else
    constexpr const char *digest = NATIVEPROFILE_GPU_REDACTION_ARMV7_SHA256;
#endif
    if (!image_path(path)) return -1;
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat before{}, after{};
    bool valid = !fstat(fd, &before) && S_ISREG(before.st_mode) && before.st_uid < 10000 &&
        !(before.st_mode & 0022) && before.st_size > 0 && before.st_size <= 2 * 1024 * 1024;
    std::string bytes;
    if (valid) {
        bytes.resize(before.st_size);
        size_t offset = 0;
        while (offset < bytes.size()) {
            const ssize_t count = pread(fd, bytes.data() + offset, bytes.size() - offset, offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            offset += static_cast<size_t>(count);
        }
        valid = offset == bytes.size() && !fstat(fd, &after) &&
            before.st_dev == after.st_dev && before.st_ino == after.st_ino &&
            before.st_size == after.st_size && before.st_mtim.tv_sec == after.st_mtim.tv_sec &&
            before.st_mtim.tv_nsec == after.st_mtim.tv_nsec && auth::sha256(bytes) == digest;
    }
    char resolved[4096]{};
    const ssize_t size = valid ? readlink(("/proc/self/fd/" + std::to_string(fd)).c_str(),
        resolved, sizeof(resolved) - 1) : -1;
    valid = size > 0 && size < static_cast<ssize_t>(sizeof(resolved) - 1) &&
        std::string(resolved, size) == path;
    if (!valid) { close(fd); return -1; }
    return fd;
}

/** Publish independent callbacks with copied profile strings and only the limited driver token. */
inline RuntimeResult install(bool enabled, int driver_control = -1,
    const std::string &vendor = {}, const std::string &renderer = {},
    const std::string &version = {}, const std::string &shader = {}) {
    RuntimeResult result;
    if (!enabled) return result;
    RuntimeMetadata metadata;
    if (vendor.size() >= sizeof(metadata.vendor) || renderer.size() >= sizeof(metadata.renderer) ||
        version.size() >= sizeof(metadata.version) || shader.size() >= sizeof(metadata.shading_language_version)) {
        result.status = -15;
        return result;
    }
    std::memcpy(metadata.vendor, vendor.data(), vendor.size());
    std::memcpy(metadata.renderer, renderer.data(), renderer.size());
    std::memcpy(metadata.version, version.data(), version.size());
    std::memcpy(metadata.shading_language_version, shader.data(), shader.size());
    if (!valid_metadata(metadata)) { result.status = -15; return result; }
    result.status = -10;
    if (prepared_path.empty()) return result;
    const int fd = verified_image(prepared_path);
    if (fd < 0) { result.status = -11; return result; }
    android_dlextinfo extension{};
    extension.flags = ANDROID_DLEXT_USE_LIBRARY_FD;
    extension.library_fd = fd;
    void *handle = android_dlopen_ext(prepared_path.c_str(), RTLD_NOW | RTLD_LOCAL, &extension);
    close(fd);
    if (!handle) { result.status = -12; return result; }
    const auto initialize = reinterpret_cast<RuntimeInstall>(dlsym(handle, "nativeprofile_gpu_redaction_install"));
    if (!initialize) { dlclose(handle); result.status = -13; return result; }
    if (initialize(runtime_protocol, driver_control, &metadata, &result)) {
        // The authenticated entry point rejects before publishing when its ABI or initial state is invalid.
        dlclose(handle);
        result.status = -14;
        return result;
    }
    // A successful publication owns a permanent loader reference. No callback receives this stack object.
    if (!result.resident) dlclose(handle);
    return result;
}
}
