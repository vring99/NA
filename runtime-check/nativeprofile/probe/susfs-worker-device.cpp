#include "../runtime/susfs-control.hpp"
#include <cstdio>
#include <sys/wait.h>

#ifndef NP_PREPARED_CONTROL
#define NP_PREPARED_CONTROL 1
#endif

/** Verify the actual SELinux transition and borrowed ioctl channel without changing any SUSFS rule. */
int main() {
    const auto *names = nativeprofile::install_names::current();
    if (!names || geteuid()) return 2;
#if NP_PREPARED_CONTROL
    const int fd = nativeprofile::susfs_control::open_channel();
#else
    const int fd = open(names->device(nativeprofile::install_names::DeviceSusfs).c_str(), O_RDWR | O_CLOEXEC | O_NOFOLLOW);
#endif
    if (fd < 0) return 3;
    const pid_t child = fork();
    if (!child) {
        if (setresuid(2000, 2000, 2000)) _exit(5);
        np_susfs_control denied{};
        denied.version = NP_SUSFS_CONTROL_VERSION; denied.size = sizeof(denied);
        denied.operation = NP_SUSFS_CONTROL_QUERY;
        const int denied_result = ioctl(fd, NP_SUSFS_CONTROL_IOCTL, &denied);
        _exit(denied_result < 0 ? 0 : 6);
    }
    int status = -1;
    if (child > 0) waitpid(child, &status, 0);
    printf("unprivileged_inherited_fd_denied=%d\n", status == 0);
    fflush(stdout);
    constexpr char worker[] = "u:r:nativeprofile_mount:s0";
    const int attr = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (attr < 0 || write(attr, worker, sizeof(worker) - 1) != sizeof(worker) - 1) return 4;
    close(attr);
    np_susfs_control receipt{};
#if NP_PREPARED_CONTROL
    const int result = nativeprofile::susfs_control::call_channel(fd, NP_SUSFS_CONTROL_QUERY, 0, 0, 0, {}, {}, &receipt);
#else
    const int result = nativeprofile::susfs_control::query(receipt);
#endif
    printf("worker_query=%d capabilities=%llu borrowed_fd_alive=%d\n", result,
        static_cast<unsigned long long>(receipt.capabilities), fcntl(fd, F_GETFD) >= 0);
    const int fresh = nativeprofile::susfs_control::call(NP_SUSFS_CONTROL_QUERY);
    printf("worker_fresh_open=%d\n", fresh);
    close(fd);
    return result || fresh != -EACCES || status ? 1 : 0;
}
