#pragma once
#include "cpu-filesystem.hpp"
#include <dlfcn.h>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace nativeprofile::cpu_filesystem {
/** Ask SELinux about the real application's source-file access; forwarding never grants the server's root access. */
class SourceAccess {
    using Check = int (*)(const char *, const char *, const char *, const char *, void *);
    void *library_ = nullptr;
    Check check_ = nullptr;
    int original_ = -1;
    std::string context_;
    std::string initialization_error_;

    /** Record loader failures without changing errno or the source-access decision. */
    void record_initialization_error() {
        const int error = errno;
        const char *detail = dlerror();
        initialization_error_ = detail ? detail : "dynamic loader returned no detail";
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "NATIVEPROFILE", "cpu_source_api_failed pid=%d stage=%s detail=%s",
                            getpid(), initialization_stage(), initialization_error_.c_str());
#endif
        errno = error;
    }

    /** Query actual lower inode labels through the pinned source, with no policy or label mutation. */
    bool allowed(const std::string &path, const char *permission, bool follow = true) const {
        const auto location = "/proc/self/fd/" + std::to_string(original_) + "/" + (path.empty() ? "." : path);
        char context[512]; struct stat info{};
        const auto length = follow ? getxattr(location.c_str(), "security.selinux", context, sizeof(context) - 1) :
            lgetxattr(location.c_str(), "security.selinux", context, sizeof(context) - 1);
        if (length <= 0 || (follow ? stat(location.c_str(), &info) : lstat(location.c_str(), &info))) return false;
        context[length] = 0;
        const char *kind = S_ISDIR(info.st_mode) ? "dir" : S_ISLNK(info.st_mode) ? "lnk_file" : "file";
        if (check_(context_.c_str(), context, kind, permission, nullptr)) { errno = EACCES; return false; }
        return true;
    }
public:
    /** Resolve the system policy-query API without changing SELinux state or the application's domain. */
    SourceAccess(int original, std::string context) : original_(original), context_(std::move(context)) {
        library_ = dlopen("libselinux.so", RTLD_NOW | RTLD_LOCAL);
        if (!library_) record_initialization_error();
        else {
            check_ = reinterpret_cast<Check>(dlsym(library_, "selinux_check_access"));
            if (!check_) record_initialization_error();
        }
    }
    SourceAccess(const SourceAccess &) = delete;
    SourceAccess &operator=(const SourceAccess &) = delete;
    /** Release only the library reference acquired by this access checker. */
    ~SourceAccess() { if (library_) dlclose(library_); }
    /** Refuse lower-node forwarding if no real application context or policy-query API is available. */
    bool ready() const { return check_ && original_ >= 0 && context_.rfind("u:r:", 0) == 0; }
    /** Identify an unmet initialization prerequisite without querying or changing policy. */
    const char *initialization_stage() const {
        if (!library_) return "load_library";
        if (!check_) return "resolve_symbol";
        if (original_ < 0) return "source_fd";
        if (context_.rfind("u:r:", 0) != 0) return "app_context";
        return "ready";
    }
    /** Expose the loader's original failure text to an independent diagnostic control. */
    const std::string &initialization_error() const { return initialization_error_; }
    /** Recheck source ancestors and the requested operation; absent lower directories add no source bytes. */
    bool permits(const std::string &path, SourceOperation operation) const {
        if (!ready()) { errno = EACCES; return false; }
        if (!allowed("", "search")) return false;
        size_t slash = 0;
        while ((slash = path.find('/', slash)) != std::string::npos) {
            if (!allowed(path.substr(0, slash++), "search")) return false;
        }
        struct stat metadata{};
        const bool follow = operation != SourceOperation::link && operation != SourceOperation::metadata;
        if (fstatat(original_, path.empty() ? "." : path.c_str(), &metadata, follow ? 0 : AT_SYMLINK_NOFOLLOW))
            return operation == SourceOperation::enumerate && errno == ENOENT;
        if (!allowed(path, "getattr", follow)) return false;
        if (operation == SourceOperation::metadata) return true;
        if (operation == SourceOperation::link) return allowed(path, "read", false);
        if (!allowed(path, "open") || !allowed(path, "read")) return false;
        return operation != SourceOperation::enumerate || allowed(path, "search");
    }
};
} // namespace nativeprofile::cpu_filesystem
