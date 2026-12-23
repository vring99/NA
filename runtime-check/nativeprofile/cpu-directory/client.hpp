#pragma once
#include "model-protocol.h"
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <string>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <unistd.h>
#include <vector>

namespace nativeprofile::cpu_directory {
/** Carry one already selected profile record without changing value, denial or absence semantics. */
struct Record {
    std::string path, bytes;
    uint32_t kind;
};

/** Own one root-only model control and an honest detached tree; no mount is attached to any namespace. */
class Snapshot {
    int control_ = -1, tree_ = -1;

    /** Release exactly one descriptor while preserving the failure that triggered cleanup. */
    static void close_owned(int &descriptor) {
        const int error = errno;
        if (descriptor >= 0) close(descriptor);
        descriptor = -1;
        errno = error;
    }

    /** Discard an unpublished or rejected snapshot without masking the precise normal-API error. */
    bool fail() {
        reset();
        return false;
    }

public:
    /** Start without opening a device, reading a source or changing process state. */
    Snapshot() = default;
    Snapshot(const Snapshot &) = delete;
    Snapshot &operator=(const Snapshot &) = delete;

    /** Retire new routing before releasing the root's tree reference on every rejected initialization path. */
    ~Snapshot() { reset(); }

    /** Close only this instance's control and tree; transferred app snapshots keep their normal independent FD lifetime. */
    void reset() {
        close_owned(control_);
        close_owned(tree_);
    }

    /** Create a committed tree against one of two fixed sysfs roots, preserving original-caller source access. */
    bool prepare(const std::string &device, const std::vector<Record> &records,
                 const std::string &source_root = "/sys/devices/system/cpu") {
        if (control_ >= 0 || tree_ >= 0) { errno = EALREADY; return false; }
        if (device.empty() || device.find('\0') != std::string::npos || records.empty()) { errno = EINVAL; return false; }
        if (source_root != "/sys/devices/system/cpu" && source_root != "/sys") { errno = EINVAL; return false; }
#if defined(SYS_fsopen) && defined(SYS_fsconfig) && defined(SYS_fsmount)
        control_ = open(device.c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
        if (control_ < 0) return false;
        struct stat control{};
        if (fstat(control_, &control)) return fail();
        if (!S_ISCHR(control.st_mode) || control.st_uid || control.st_gid || (control.st_mode & 0077)) {
            errno = EPERM; return fail();
        }
        na_cpu_model_features features{};
        if (ioctl(control_, NA_CPU_MODEL_FEATURES, &features)) return fail();
        const auto required = NA_CPU_MODEL_FEATURE_SOURCE_TREE | NA_CPU_MODEL_FEATURE_PATH_ROUTE;
        if (features.version != NA_CPU_MODEL_VERSION || features.reserved[0] || features.reserved[1] ||
            (features.flags & required) != required) { errno = EOPNOTSUPP; return fail(); }
        if (source_root == "/sys" && !(features.flags & NA_CPU_MODEL_FEATURE_SYSTEM_PATHS)) {
            errno = EOPNOTSUPP; return fail();
        }
        if (ioctl(control_, NA_CPU_MODEL_BEGIN, 0)) return fail();
        for (const auto &record : records) {
            if (record.path.size() > NA_CPU_MODEL_MAX_PATH || record.bytes.size() > NA_CPU_MODEL_MAX_VALUE ||
                record.path.find('\0') != std::string::npos ||
                (record.kind != NA_CPU_MODEL_VALUE && !record.bytes.empty())) { errno = EINVAL; return fail(); }
            na_cpu_model_record request{NA_CPU_MODEL_VERSION, record.kind, static_cast<uint32_t>(record.path.size()),
                static_cast<uint32_t>(record.bytes.size()), reinterpret_cast<uintptr_t>(record.path.data()),
                record.bytes.empty() ? 0 : reinterpret_cast<uintptr_t>(record.bytes.data()), {0, 0}};
            if (ioctl(control_, NA_CPU_MODEL_ADD, &request)) return fail();
        }
        if (ioctl(control_, NA_CPU_MODEL_COMMIT, 0)) return fail();
        const auto slash = device.rfind('/');
        const std::string fs_name = slash == std::string::npos ? device : device.substr(slash + 1);
        if (fs_name.empty()) { errno = EINVAL; return fail(); }
        int context = static_cast<int>(syscall(SYS_fsopen, fs_name.c_str(), FSOPEN_CLOEXEC));
        if (context < 0) return fail();
        const bool configured =
            syscall(SYS_fsconfig, context, FSCONFIG_SET_STRING, "context", "u:object_r:system_file:s0", 0) == 0 &&
            syscall(SYS_fsconfig, context, FSCONFIG_SET_STRING, "fscontext", "u:object_r:tmpfs:s0", 0) == 0 &&
            syscall(SYS_fsconfig, context, FSCONFIG_CMD_CREATE, nullptr, nullptr, 0) == 0;
        const unsigned int attributes = static_cast<unsigned int>(
            MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC);
        if (configured)
            tree_ = static_cast<int>(syscall(SYS_fsmount, context, FSMOUNT_CLOEXEC,
                attributes));
        close_owned(context);
        if (!configured || tree_ < 0) return fail();
        struct statfs filesystem{};
        if (fstatfs(tree_, &filesystem)) return fail();
        if (filesystem.f_type != 0x4e414350) { errno = EXDEV; return fail(); }
        int source = open(source_root.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
        if (source < 0) return fail();
        bool attached = false;
        if (!fstatfs(source, &filesystem)) {
            if (filesystem.f_type != SYSFS_MAGIC) {
                errno = EXDEV;
            } else {
                na_cpu_model_source_tree request{NA_CPU_MODEL_VERSION, tree_, source, 0};
                attached = ioctl(control_, NA_CPU_MODEL_ATTACH_SOURCE_TREE, &request) == 0;
            }
        }
        close_owned(source);
        if (!attached) return fail();
        /* SCM_RIGHTS accepts the fsmount O_PATH handle; Binder needs an ordinary readable directory descriptor. */
        const int readable = openat(tree_, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (readable < 0) return fail();
        close_owned(tree_);
        tree_ = readable;
        return true;
#else
        errno = EOPNOTSUPP;
        return false;
#endif
    }

    /** Expose only the ordinary tree FD for SCM_RIGHTS transfer; the root control stays in the trusted worker. */
    int descriptor() const { return tree_; }

    /** Expose the root-only control solely for a trusted companion lease transfer after successful application readback. */
    int control_descriptor() const { return control_; }

    /** Bind the tree only after the exact target has reported its received FD; the kernel verifies the same file object. */
    bool bind(int pid, uint32_t uid, uint64_t ticks, int target_descriptor, int namespace_descriptor) {
        if (control_ < 0 || tree_ < 0 || pid <= 0 || !ticks ||
            target_descriptor < 0 || namespace_descriptor < 0) { errno = EINVAL; return false; }
        na_cpu_model_route request{NA_CPU_MODEL_VERSION, static_cast<uint32_t>(pid), uid,
            target_descriptor, namespace_descriptor, tree_, ticks, {0, 0}};
        return ioctl(control_, NA_CPU_MODEL_ROUTE, &request) == 0;
    }

    /** Revoke new path routing without invalidating any snapshot FD already opened by the application. */
    bool unbind() {
        if (control_ < 0) { errno = EBADF; return false; }
        return ioctl(control_, NA_CPU_MODEL_UNROUTE, 0) == 0;
    }

    /** Hand the active root control to the authenticated companion's exact-owner lease after successful app readback. */
    int release_control() {
        const int descriptor = control_;
        control_ = -1;
        return descriptor;
    }
};
} // namespace nativeprofile::cpu_directory
