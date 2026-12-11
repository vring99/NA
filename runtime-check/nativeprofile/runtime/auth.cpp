#include "auth.hpp"
#include "install_names.hpp"
#include "cache.hpp"
#include "auth_build.hpp"
#include "profile.hpp"
#include "cpu_data.hpp"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <cerrno>
#include <sstream>
#if defined(__ANDROID__)
#include "immutable_integrity.hpp"
#endif

namespace nativeprofile::auth {
#if defined(__ANDROID__)
static integrity::FileVerifier immutable_programs;
#endif
/** Read and stability-check a bounded file without trusting path links or short reads. */
std::string read_regular(const std::string &path, size_t limit) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    struct stat before{}, after{};
    std::string bytes;
    if (!fstat(fd, &before) && S_ISREG(before.st_mode) && before.st_size > 0 && static_cast<uint64_t>(before.st_size) <= limit) {
        bytes.resize(before.st_size);
        size_t offset = 0;
        while (offset < bytes.size()) {
            auto count = read(fd, bytes.data() + offset, bytes.size() - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { bytes.clear(); break; }
            offset += static_cast<size_t>(count);
        }
        if (fstat(fd, &after) || before.st_size != after.st_size || before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
            before.st_mtim.tv_nsec != after.st_mtim.tv_nsec) bytes.clear();
    }
    close(fd); return bytes;
}

/** Safely persist state/config next to its destination while retaining an existing SELinux label. */
bool atomic_write(const std::string &directory, const std::string &name, const std::string &bytes, unsigned mode) {
    if (name.empty() || name.find('/') != std::string::npos || name == "." || name == "..") return false;
    int dir = open(directory.c_str(), O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (dir < 0) return false;
    const auto temp = ".np-write-" + std::to_string(getpid()) + "-" + name;
    int fd = openat(dir, temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, mode);
    if (fd < 0) { close(dir); return false; }
    size_t offset = 0;
    while (offset < bytes.size()) {
        auto count = write(fd, bytes.data() + offset, bytes.size() - offset);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        offset += static_cast<size_t>(count);
    }
    char label[256]{};
    const auto size = lgetxattr((directory + "/" + name).c_str(), "security.selinux", label, sizeof(label));
    bool ready = offset == bytes.size() && !fchmod(fd, mode) &&
        (size <= 0 || !fsetxattr(fd, "security.selinux", label, size, 0)) && !fsync(fd);
    close(fd);
    if (!ready || renameat(dir, temp.c_str(), dir, name.c_str())) {
        unlinkat(dir, temp.c_str(), 0); close(dir); return false;
    }
    ready = !fsync(dir); close(dir); return ready;
}

/** Decode the public compile-time anchor; the private key is never compiled into the module. */
std::string public_key() { std::string key; unhex(NATIVEPROFILE_AUTH_PUBLIC, key); return key; }
/** Identify the exact release/debug build rather than trusting external editable metadata. */
std::string build_id() { return NATIVEPROFILE_AUTH_BUILD; }
/** Record the compiled metadata from module.prop; the signed .version must match these bytes. */
std::string version_record() {
    return std::string(NATIVEPROFILE_AUTH_VERSION) + "\nbuild=" + build_id() +
        "\nbuildType=" + NATIVEPROFILE_AUTH_VARIANT +
        "\nversionCode=" NATIVEPROFILE_AUTH_VERSION_CODE "\nconfigProtocol=server-install-v1\n";
}

/** Verify fixed programs and the LKM checksum list; large optional kernel artifacts are checked only at boot. */
bool verify_manifest(const std::string &module, std::string &error) {
    error = "module_directory_invalid";
    struct stat directory{};
    for (const auto &path : {module, module + "/bin", module + "/zygisk"}) {
        if (lstat(path.c_str(), &directory) || !S_ISDIR(directory.st_mode)) return false;
    }
    error = "version_mismatch";
    if (read_regular(module + "/.version", 1024) != version_record()) return false;
    Json claims;
    if (!signed_claims(read_regular(module + "/.manifest.json", 90000), public_key(), claims, error)) return false;
    error = "manifest_invalid";
    if (!string_claim(claims, "protocol", "nativeprofile.manifest.v1") || !string_claim(claims, "module", "native_profile") ||
        !string_claim(claims, "build", build_id()) || !claims.contains("files") || !claims["files"].is_object() ||
        claims["files"].size() < 9 || claims["files"].size() > 32) return false;
    for (const char *required : {".version", "service.sh", "action.sh", "webui.sh", "post-fs-data.sh", "framework-compat.sh", "bin/nativeprofile-framework-compiler.jar",
        "bin/nativeprofile-framework-agent-arm64.so", "bin/nativeprofile-framework-agent-armv7.so", "kernel-modules.sh", "identity.sh", "cpu-directory.sh", "uninstall.sh", "ko/SHA256SUMS", "sepolicy.rule", "zygisk/arm64-v8a.so", "zygisk/armeabi-v7a.so",
        "bin/nativeprofile-status-arm64", "bin/nativeprofile-status-armv7", "bin/nativeprofile-boot-arm64", "bin/nativeprofile-boot-armv7", "bin/magiskpolicy-arm64", "bin/na-policy-guard-arm64"}) {
        if (!claims["files"].contains(required)) return false;
    }
    for (auto item = claims["files"].begin(); item != claims["files"].end(); ++item) {
        const auto name = item.key();
        if (name.empty() || name.front() == '/' || name.find("..") != std::string::npos || name.find('\\') != std::string::npos ||
            !item.value().is_string() || item.value().get<std::string>().size() != 64) return false;
#if defined(__ANDROID__)
        const int fd = open((module + "/" + name).c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        const bool verified = fd >= 0 && immutable_programs.verify(fd, item.value().get<std::string>(), sha256);
        if (fd >= 0) close(fd);
        if (!verified) { error = "file_integrity"; return false; }
#else
        const auto bytes = read_regular(module + "/" + name, 16 * 1024 * 1024);
        if (bytes.empty() || sha256(bytes) != item.value().get<std::string>()) { error = "file_integrity"; return false; }
#endif
    }
    error.clear(); return true;
}

/** Protect only exact descriptors whose bytes match a current build's signed manifest; never require support. */
unsigned prepare_immutable_manifest_files(const std::string &module) {
#if defined(__ANDROID__)
    std::string error;
    Json claims;
    if (!verify_manifest(module, error) ||
        !signed_claims(read_regular(module + "/.manifest.json", 90000), public_key(), claims, error) ||
        !string_claim(claims, "protocol", "nativeprofile.manifest.v1") ||
        !string_claim(claims, "module", "native_profile") || !string_claim(claims, "build", build_id()) ||
        !claims.contains("files") || !claims["files"].is_object()) return 0;
    unsigned protected_files = 0;
    for (auto item = claims["files"].begin(); item != claims["files"].end(); ++item) {
        const auto name = item.key();
        if (name.empty() || name.front() == '/' || name.find("..") != std::string::npos || name.find('\\') != std::string::npos ||
            !item.value().is_string() || item.value().get<std::string>().size() != 64) continue;
        const int fd = open((module + "/" + name).c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0 && immutable_programs.verify(fd, item.value().get<std::string>(), sha256) && integrity::enable_immutable(fd))
            ++protected_files;
        if (fd >= 0) close(fd);
    }
    return protected_files;
#else
    (void)module;
    return 0;
#endif
}

/** Load the private local key and bind it to the current device, never to a stored identity. */
bool load_binding(const Identity &identity, Binding &binding, std::string &key, std::string &error) {
    error = "identity_unavailable";
    if (identity.cpuid.empty() || identity.device_hash.size() != 64) return false;
    struct stat directory{};
    if (lstat(kStateDirectory, &directory) || !S_ISDIR(directory.st_mode) || directory.st_uid != 0 || (directory.st_mode & 0077)) {
        error = "state_directory_invalid"; return false;
    }
    error = "install_state_invalid";
    const auto key_path = std::string(kStateDirectory) + "/config.key";
    struct stat key_info{};
    if (lstat(key_path.c_str(), &key_info) || !S_ISREG(key_info.st_mode) || key_info.st_uid != 0 || (key_info.st_mode & 0077)) return false;
    key = read_regular(key_path, 32);
    if (key.size() != 32) return false;
    binding = {identity.device_hash, build_id()};
    error.clear(); return true;
}

/** Require SO-verified local configuration and program integrity before Java/property and CPU use. */
Result check(const std::string &module, const std::string &config, bool with_config, bool allow_disabled) {
    Result result;
    if ((!allow_disabled && access((module + "/disable").c_str(), F_OK) == 0) || access((module + "/remove").c_str(), F_OK) == 0) {
        result.code = "module_disabled"; return result;
    }
    if (!verify_manifest(module, result.code)) return result;
    Binding binding;
    std::string key;
    WipeString wipe(key);
    if (!load_binding(collect_identity(), binding, key, result.code)) return result;
    cache::Snapshot snapshot;
    if (!cache::get(module, snapshot, result.code, allow_disabled)) return result;
    if (with_config && snapshot.config.dump() != config) { result.code = "config_changed"; return result; }
    result.authorized = true; result.code = "authorized"; return result;
}

/** Bootstrap the local key and this installation's authenticated naming map under the same lock.
 * Explicit installs rotate the map; existing encrypted configuration with a missing key still requires an explicit reset. */
bool initialize(const std::string &module, std::string &error, bool new_install) {
    if (geteuid() != 0) { error = "root_required"; return false; }
    if (!verify_manifest(module, error)) return false;
    const auto identity = collect_identity();
    if (identity.cpuid.empty()) { error = "identity_unavailable"; return false; }
    if (mkdir(kStateDirectory, 0700) && errno != EEXIST) { error = "state_write_failed"; return false; }
    struct stat info{};
    if (lstat(kStateDirectory, &info) || !S_ISDIR(info.st_mode) || info.st_uid != 0 || chmod(kStateDirectory, 0700)) {
        error = "state_directory_invalid"; return false;
    }
    int lock = open((std::string(kStateDirectory) + "/install.lock").c_str(), O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lock < 0 || flock(lock, LOCK_EX)) { if (lock >= 0) close(lock); error = "state_locked"; return false; }
    const auto keyPath = std::string(kStateDirectory) + "/config.key";
    bool valid = true;
    if (lstat(keyPath.c_str(), &info)) {
        valid = errno == ENOENT;
        // Do not silently replace a lost install key or bypass existing encrypted edits.
        for (const char *name : {"config.enc", "overrides.enc"}) {
            const auto path = std::string(kStateDirectory) + "/" + name;
            if (!lstat(path.c_str(), &info) || errno != ENOENT) valid = false;
        }
        std::string key;
        WipeString wipe(key);
        if (valid) valid = random_bytes(32, key) && atomic_write(kStateDirectory, "config.key", key);
        if (!valid) error = "install_state_invalid";
    }
    Binding binding;
    std::string key;
    WipeString wipe(key);
    valid = valid && load_binding(identity, binding, key, error);
    if (valid) valid = install_names::ensure(module, key, error, new_install);

    close(lock);
    if (!valid && error.empty()) error = "state_write_failed";
    return valid;
}

/** Run installation in the sibling SO; the status executable never decrypts configuration. */
bool install_defaults(const std::string &module, bool enabled, bool cpu_enabled, std::string &error) {
#if defined(__aarch64__)
    const auto loader = module + "/bin/nativeprofile-boot-arm64";
#else
    const auto loader = module + "/bin/nativeprofile-boot-armv7";
#endif
    const pid_t child = fork();
    if (child == 0) { execl(loader.c_str(),loader.c_str(),"--install-defaults",enabled?"true":"false",cpu_enabled?"true":"false",static_cast<char *>(nullptr)); _exit(3); }
    if (child < 0) { error = "loader_failed"; return false; }
    int status = 0;
    for (unsigned attempt = 0; attempt < 100; ++attempt) {
        if (waitpid(child,&status,WNOHANG) == child) {
            if (WIFEXITED(status) && WEXITSTATUS(status) == 0) return true;
            error = "cache_defaults_failed"; return false;
        }
        usleep(100000);
    }
    kill(child,SIGKILL); while (waitpid(child,&status,0) < 0 && errno == EINTR) {}
    error = "loader_timeout"; return false;
}
} // namespace nativeprofile::auth
