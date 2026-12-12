#include "../runtime/file-view.hpp"
#include "fixture-child.hpp"
#include <cstdio>
#include <sys/socket.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <time.h>

/** Read the application's original namespace symlink only after the production acquisition helper has returned. */
static int observe_child(int socket, pid_t parent) {
    if (!nativeprofile::cpu_directory::fixture::bind_parent(parent)) return 2;
    char marker = 0;
    if (read(socket, &marker, 1) != 1 || marker != 'R') return 3;
    timespec now{};
    if (clock_gettime(CLOCK_REALTIME_COARSE, &now)) return 4;
    usleep(100);
    struct stat link{};
    if (fstatat(AT_FDCWD, "/proc/self/ns/mnt", &link, AT_SYMLINK_NOFOLLOW)) return 5;
    const int64_t delta = (static_cast<int64_t>(link.st_ctim.tv_sec) - now.tv_sec) * 1000000000LL +
        link.st_ctim.tv_nsec - now.tv_nsec;
    std::printf("NAMESPACE_OBSERVATION delta_ns=%lld original_symlink_mode=%o real_ART=false\n",
        static_cast<long long>(delta), link.st_mode & S_IFMT);
    std::fflush(stdout);
    return delta < 0 ? 1 : 0;
}

/** Exercise the actual namespace acquisition helper against one owned child, without changing credentials, namespaces or metadata. */
int main() {
    if (getuid()) return 2;
    int sockets[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets)) return 3;
    const timeval timeout{5, 0};
    for (int socket : sockets) setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    const pid_t parent = getpid(), child = fork();
    if (!child) {
        close(sockets[0]);
        _exit(observe_child(sockets[1], parent));
    }
    close(sockets[1]);
    nativeprofile::cpu_directory::fixture::Child owned(child);
    const int space = nativeprofile::file_view::open_mount_namespace(child);
    struct statfs filesystem{};
    const bool genuine = space >= 0 && !fstatfs(space, &filesystem) && filesystem.f_type == 0x6e736673;
    usleep(30000);
    const char marker = genuine ? 'R' : 'E';
    const bool sent = write(sockets[0], &marker, 1) == 1;
    if (space >= 0) close(space);
    const auto result = owned.wait(7000);
    close(sockets[0]);
    const bool complete = result.reaped && !result.timed_out && WIFEXITED(result.status);
    const int observed = complete ? WEXITSTATUS(result.status) : -1;
    std::printf("NAMESPACE_OBSERVATION genuine_nsfs=%d child_complete=%d observation_exit=%d real_ART=false bits=%zu\n",
        genuine, complete, observed, sizeof(void *) * 8);
    return genuine && sent && complete && !observed ? 0 : 1;
}
