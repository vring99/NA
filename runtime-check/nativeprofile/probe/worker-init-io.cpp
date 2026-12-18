#include "runtime/cpu-source-access.hpp"
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

struct WorkerIoResult {
    int transition_error, pipe_error, pipe_write, pipe_write_error, pipe_read, pipe_read_error;
    int sockets_error, socket_write, socket_write_error, socket_read, socket_read_error;
    int fork_error, child_unshare_error, child_write, child_write_error, parent_poll, parent_read, parent_read_error;
};

/** Isolate anonymous-pipe/socket/fork readiness operations in NA's existing worker domain without mounts or policy changes. */
int main() {
    if (geteuid() != 0) return 2;
    auto *r = static_cast<WorkerIoResult *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (r == MAP_FAILED) return 3;
    std::memset(r, 0, 4096);
    const pid_t worker = fork();
    if (worker == 0) {
        constexpr char domain[] = "u:r:nativeprofile_mount:s0";
        int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        if (fd < 0 || write(fd, domain, sizeof(domain)-1) != sizeof(domain)-1) {
            r->transition_error = errno; _exit(4);
        }
        close(fd);
        int pipe[2]{-1,-1}, sockets[2]{-1,-1};
        if (pipe2(pipe, O_CLOEXEC | O_NONBLOCK)) r->pipe_error = errno;
        else {
            r->pipe_write = static_cast<int>(write(pipe[1], "P", 1));
            r->pipe_write_error = r->pipe_write < 0 ? errno : 0;
            char byte;
            r->pipe_read = static_cast<int>(read(pipe[0], &byte, 1));
            r->pipe_read_error = r->pipe_read < 0 ? errno : 0;
        }
        if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets)) r->sockets_error = errno;
        else {
            r->socket_write = static_cast<int>(send(sockets[1], "S", 1, MSG_NOSIGNAL | MSG_DONTWAIT));
            r->socket_write_error = r->socket_write < 0 ? errno : 0;
            char byte;
            r->socket_read = static_cast<int>(recv(sockets[0], &byte, 1, MSG_DONTWAIT));
            r->socket_read_error = r->socket_read < 0 ? errno : 0;
        }
        if (!r->pipe_error) {
            const pid_t child = fork();
            if (child < 0) r->fork_error = errno;
            else if (child == 0) {
                close(pipe[0]);
                if (unshare(CLONE_NEWNS)) r->child_unshare_error = errno;
                r->child_write = static_cast<int>(write(pipe[1], "R", 1));
                r->child_write_error = r->child_write < 0 ? errno : 0;
                close(pipe[1]); _exit(0);
            } else {
                close(pipe[1]); pollfd ready{pipe[0], POLLIN, 0};
                r->parent_poll = poll(&ready, 1, 2000);
                char byte;
                r->parent_read = static_cast<int>(read(pipe[0], &byte, 1));
                r->parent_read_error = r->parent_read < 0 ? errno : 0;
                while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
            }
        }
        _exit(0);
    }
    if (worker < 0) { munmap(r, 4096); return 5; }
    int status=0;
    while (waitpid(worker, &status, 0) < 0) if (errno != EINTR) { munmap(r,4096); return 6; }
    std::printf("worker_transition_errno=%d pipe_create_errno=%d write=%d write_errno=%d read=%d read_errno=%d\n",
                r->transition_error,r->pipe_error,r->pipe_write,r->pipe_write_error,r->pipe_read,r->pipe_read_error);
    std::printf("socket_create_errno=%d send=%d send_errno=%d recv=%d recv_errno=%d\n",
                r->sockets_error,r->socket_write,r->socket_write_error,r->socket_read,r->socket_read_error);
    std::printf("fork_errno=%d child_unshare_errno=%d child_ready_write=%d write_errno=%d parent_poll=%d parent_read=%d read_errno=%d\n",
                r->fork_error,r->child_unshare_error,r->child_write,r->child_write_error,r->parent_poll,r->parent_read,r->parent_read_error);
    const bool ok = WIFEXITED(status) && WEXITSTATUS(status)==0 && !r->transition_error && !r->pipe_error &&
        r->pipe_write==1 && r->pipe_read==1 && !r->sockets_error && r->socket_write==1 && r->socket_read==1 &&
        !r->fork_error && !r->child_unshare_error && r->child_write==1 && r->parent_read==1;
    munmap(r,4096); return ok?0:1;
}
