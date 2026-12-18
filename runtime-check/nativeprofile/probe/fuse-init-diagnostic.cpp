#include "runtime/cpu-source-access.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

/** Test an empty FUSE attachment in a new private namespace; never replace an existing mount or serve data. */
int main(int argc, char **argv) {
    constexpr char prefix[] = "/data/local/tmp/na-fuse-init-";
    if ((argc != 2 && argc != 3 && argc != 4) || geteuid() != 0) return 2;
    const bool separate_fs_context = argc >= 3 && std::strcmp(argv[2], "--separate-fs-context") == 0;
    const bool worker_domain = argc == 4 && std::strcmp(argv[3], "--worker-domain") == 0;
    if ((argc >= 3 && !separate_fs_context) || (argc == 4 && !worker_domain)) return 2;
    const char *target = argv[1];
    const size_t size = std::strlen(target);
    if (size < sizeof(prefix) + 5 || size >= 1024 || std::strncmp(target, prefix, sizeof(prefix) - 1) ||
        std::strcmp(target + size - 5, "/view") ||
        std::strspn(target, "/abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") != size) return 2;
    char parent[1024]; std::memcpy(parent, target, size - 5); parent[size - 5] = 0;
    char resolved[4096]; struct stat owner{};
    if (!realpath(parent, resolved) || std::strcmp(parent, resolved) || lstat(parent, &owner) ||
        !S_ISDIR(owner.st_mode) || owner.st_uid != 0) return 3;
    struct stat existing{};
    if (lstat(target, &existing) == 0 || errno != ENOENT) return 4;
    int connection = -1; bool directory = false, attached = false; int dependency_error = 0;
    // Reclaim only this process's new mount, descriptor and exact empty test directory.
    const auto finish = [&](const char *stage, int error) {
        std::printf("fuse_control_stage=%s errno=%d detail=%s\n", stage, error, error ? std::strerror(error) : "ok");
        int cleanup_error = 0;
        if (attached && umount2(target, MNT_DETACH)) cleanup_error = errno;
        if (connection >= 0) close(connection);
        if (directory && rmdir(target) && !cleanup_error) cleanup_error = errno;
        std::printf("fuse_control_cleanup_errno=%d source_dependency_errno=%d existing_mounts_modified=0 data_served=0\n",
                    cleanup_error, dependency_error);
        return error || cleanup_error || dependency_error ? 1 : 0;
    };
    alarm(10);
    struct stat before{}, after{};
    if (stat("/proc/self/ns/mnt", &before)) return finish("namespace_before", errno);
    if (unshare(CLONE_NEWNS)) return finish("unshare", errno);
    if (stat("/proc/self/ns/mnt", &after)) return finish("namespace_after", errno);
    if (before.st_ino == after.st_ino) return finish("namespace_not_isolated", EPROTO);
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return finish("private_propagation", errno);
    if (worker_domain) {
        constexpr char context[] = "u:r:nativeprofile_mount:s0";
        const int attribute = open("/proc/self/attr/current", O_RDWR | O_CLOEXEC);
        if (attribute < 0) return finish("worker_context_open", errno);
        const auto written = write(attribute, context, sizeof(context) - 1);
        const int error = errno; close(attribute);
        if (written != sizeof(context) - 1) return finish("worker_context_write", error ? error : EIO);
        char observed_context[128]{};
        const int observed_attribute = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
        if (observed_attribute < 0) return finish("worker_context_read", errno);
        const auto observed_size = read(observed_attribute, observed_context, sizeof(observed_context) - 1);
        const int observed_error = errno; close(observed_attribute);
        if (observed_size <= 0) return finish("worker_context_read", observed_error ? observed_error : EIO);
        if (std::strcmp(observed_context, context)) return finish("worker_context_mismatch", EPROTO);
        std::printf("diagnostic_worker_domain=%s\n", context);
        const int source = open("/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (source < 0) dependency_error = errno;
        else {
            nativeprofile::cpu_filesystem::SourceAccess access(source, context);
            const bool permitted = access.ready() && access.permits("online", nativeprofile::cpu_filesystem::SourceOperation::read);
            const int access_error = permitted ? 0 : errno;
            std::printf("worker_source_api_ready=%d worker_source_query_allowed=%d source_errno=%d source_stage=%s source_detail=%s\n",
                        access.ready(), permitted, access_error, access.initialization_stage(), access.initialization_error().c_str());
            if (!permitted) dependency_error = access_error ? access_error : EACCES;
            close(source);
        }
    }
    connection = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    if (connection < 0) return finish("open_fuse", errno);
    if (mkdir(target, 0700)) return finish("mkdir", errno);
    directory = true;
    constexpr char context[] = "u:object_r:system_file:s0";
    if (setxattr(target, "security.selinux", context, sizeof(context), 0)) return finish("label", errno);
    char options[256];
    std::snprintf(options, sizeof(options),
        "fd=%d,rootmode=40700,user_id=0,group_id=0,allow_other,default_permissions,max_read=8192,context=%s%s",
        connection, context, separate_fs_context ? ",fscontext=u:object_r:fuse:s0" : "");
    std::printf("fuse_control_fscontext=%s\n", separate_fs_context ? "fuse" : "context_only");
    if (mount("diagnostic", target, "fuse", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, options))
        return finish("mount", errno);
    attached = true;
    return finish("mounted", 0);
}
