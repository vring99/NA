#include "../proc_mount.hpp"
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sched.h>
#include <sys/wait.h>

/** Read the mount table or a test file from this process's private namespace. */
std::string read_text(const char *path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    std::string result;
    char bytes[4096];
    ssize_t count;
    while ((count = read(fd, bytes, sizeof(bytes))) > 0) result.append(bytes, count);
    close(fd);
    return result;
}

/** Compare linked and unlinked meminfo bind sources using the production proc transaction. */
int exercise(bool deleted, bool synthetic) {
    if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 10;
    char directory[] = "/data/local/tmp/na-meminfo-probe-XXXXXX";
    if (!mkdtemp(directory)) return 11;
    const auto source = std::string(directory) + "/meminfo";
    const int fd = open(source.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0444);
    constexpr char payload[] = "MemTotal:        7900000 kB\n";
    if (fd < 0 || write(fd, payload, sizeof(payload) - 1) != sizeof(payload) - 1) return 12;
    close(fd);
    if (mount(source.c_str(), "/proc/meminfo", nullptr, MS_BIND, nullptr)) return 13;
    if (deleted && unlink(source.c_str())) return 14;
    auto info = read_text("/proc/self/mountinfo");
    if (synthetic) info = "20 1 0:1 / /proc rw - proc proc rw\n21 20 0:2 / /proc/meminfo rw - tmpfs tmpfs rw\n";
    const auto tree = nativeprofile::parse_proc_tree(info);
    bool started = false, restored = false, same_contents = false;
    std::string stage;
    int error = 0;
    {
        nativeprofile::ProcMountSwap transaction;
        started = transaction.begin("hidepid=2,gid=3009", info);
        stage = transaction.failure_stage();
        error = transaction.failure_errno();
        same_contents = read_text("/proc/meminfo") == payload;
        restored = transaction.rollback();
    }
    const bool original_readable = read_text("/proc/meminfo") == payload;
    umount2("/proc/meminfo", MNT_DETACH);
    if (!deleted) unlink(source.c_str());
    rmdir(directory);
    printf("deleted=%d synthetic=%d parse=%d children=%zu begin=%d stage=%s errno=%d same_contents=%d rollback=%d original_readable=%d\n",
        deleted, synthetic, tree.replaceable, tree.nested.size(), started, stage.c_str(), error,
        same_contents, restored, original_readable);
    return restored && original_readable ? 0 : 15;
}

/** Run each case in a separate child namespace; report observations without treating failure as a fix. */
int main(int argc, char **) {
    setbuf(stdout, nullptr);
    for (bool deleted : {false, true}) {
        const pid_t child = fork();
        if (!child) _exit(exercise(deleted, argc > 1));
        int status = 0;
        if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) {
            printf("case_exit=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
            return 1;
        }
    }
    return 0;
}
