#include "../cpu_provider.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <grp.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/xattr.h>

/** Read the creation tick from a disposable process without trusting a guessed PID identity. */
uint64_t ticks(pid_t pid) {
    char path[64], line[4096]; snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *file = fopen(path, "re"); if (!file) return 0;
    const bool ok = fgets(line, sizeof(line), file); fclose(file);
    char *cursor = ok ? strrchr(line, ')') : nullptr;
    if (!cursor) return 0;
    ++cursor;
    for (int field = 3; field <= 22; ++field) {
        while (*cursor == ' ') ++cursor;
        if (field == 22) return strtoull(cursor, nullptr, 10);
        while (*cursor && *cursor != ' ') ++cursor;
    }
    return 0;
}

/** Read a random provider node with an actual installed app's Unix UID/GID and SELinux context. */
int main(int argc, char **argv) {
    if ((argc != 4 && argc != 6) || getuid()) return 2;
    const unsigned uid = strtoul(argv[1], nullptr, 10), gid = strtoul(argv[2], nullptr, 10);
    int commands[2], replies[2]; if (pipe(commands) || pipe(replies)) return 3;
    const std::string bytes = "processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\nHardware\t: App Test\n" + std::string(160, 'x') + "\n";
    const pid_t child = fork();
    if (!child) {
        close(commands[1]); close(replies[0]);
        bool ready = !setgroups(0, nullptr) && !setresgid(gid, gid, gid) && !setresuid(uid, uid, uid);
        const int attr = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        ready = ready && attr >= 0 && write(attr, argv[3], strlen(argv[3])) == static_cast<ssize_t>(strlen(argv[3]));
        if (attr >= 0) close(attr);
        int result = ready ? 1 : 0;
        write(replies[1], &result, sizeof(result));
        if (!ready) _exit(4);
        char path[128]{};
        if (read(commands[0], path, sizeof(path)) <= 0) _exit(5);
        const int fd = open(path, O_RDONLY | O_CLOEXEC);
        char output[1024]{};
        const ssize_t length = fd >= 0 ? read(fd, output, sizeof(output)) : -1;
        result = length == static_cast<ssize_t>(bytes.size()) && std::string(output, length > 0 ? length : 0) == bytes;
        write(replies[1], &result, sizeof(result));
        if (fd >= 0) close(fd);
        _exit(result ? 0 : 6);
    }
    close(commands[0]); close(replies[1]);
    int ready = 0; read(replies[0], &ready, sizeof(ready));
    const auto path = ready ? nativeprofile::cpu_provider_publish(child, uid, ticks(child), bytes,
        argc == 6 ? argv[4] : "na_cpu_provider", argc == 6 ? argv[5] : NA_CPU_DATA_PREFIX) : "";
    char label[256]{};
    const ssize_t label_size = path.empty() ? -1 : getxattr(path.c_str(), "security.selinux", label, sizeof(label) - 1);
    printf("app_identity_ready=%d path=%s label=%s label_bytes=%zd\n", ready, path.c_str(), label, label_size);
    int result = 0;
    if (!path.empty()) { write(commands[1], path.c_str(), path.size() + 1); read(replies[0], &result, sizeof(result)); }
    else if (child > 0) kill(child, SIGTERM);
    int status = 0; if (child > 0) waitpid(child, &status, 0);
    printf("app_identity_cpu_read=%d child_status=%d\n", result, status);
    return result ? 0 : 1;
}
