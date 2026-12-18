#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

struct ContextResult {
    int open_error, written, write_error, read_error;
    int inherited_read, inherited_read_error, inherited_send, inherited_send_error;
    char actual[256];
};

/** Read this process's own context only, preserving the operation's failure in the returned integer. */
int own_context(char *out, size_t size) {
    const int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    const auto count = read(fd, out, size - 1);
    const int error = count < 0 ? errno : 0;
    close(fd);
    if (count < 0) return error;
    out[count] = 0;
    size_t length = std::strlen(out);
    while (length && out[length - 1] == '\n') out[--length] = 0;
    return 0;
}

/** Test only a forked child's transition into the module's existing restricted worker domain; change no policy. */
int main() {
    if (geteuid() != 0) return 2;
    constexpr char target[] = "u:r:nativeprofile_mount:s0";
    char before[256]{};
    if (const int error = own_context(before, sizeof(before))) return error;
    void *library = dlopen("libselinux.so", RTLD_NOW | RTLD_LOCAL);
    using Canonicalize = int (*)(const char *, char **);
    using FreeContext = void (*)(char *);
    const auto canonicalize = library ? reinterpret_cast<Canonicalize>(dlsym(library, "security_canonicalize_context")) : nullptr;
    const auto free_context = library ? reinterpret_cast<FreeContext>(dlsym(library, "freecon")) : nullptr;
    char *canonical = nullptr;
    const int canonical_result = canonicalize && free_context ? canonicalize("u:r:ksu:s0", &canonical) : -1;
    const int canonical_error = canonical_result ? errno : 0;
    std::printf("ksu_canonical_available=%d result=%d errno=%d value=%s matches_current=%d\n",
                canonicalize && free_context, canonical_result, canonical_error, canonical ? canonical : "",
                canonical && std::strcmp(before, canonical) == 0);
    if (canonical && free_context) free_context(canonical);
    if (library) dlclose(library);
    const int inherited = open("/sys/devices/system/cpu/online", O_RDONLY | O_CLOEXEC);
    int sockets[2]{-1, -1};
    if (inherited < 0 || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets)) return 6;
    auto *result = static_cast<ContextResult *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                                                    MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (result == MAP_FAILED) return 3;
    std::memset(result, 0, 4096);
    alarm(5);
    const pid_t child = fork();
    if (child == 0) {
        const int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        if (fd < 0) result->open_error = errno;
        else {
            result->written = static_cast<int>(write(fd, target, sizeof(target) - 1));
            result->write_error = result->written < 0 ? errno : 0;
            close(fd);
        }
        result->read_error = own_context(result->actual, sizeof(result->actual));
        char bytes[32];
        result->inherited_read = static_cast<int>(pread(inherited, bytes, sizeof(bytes), 0));
        result->inherited_read_error = result->inherited_read < 0 ? errno : 0;
        result->inherited_send = static_cast<int>(send(sockets[1], "C", 1, MSG_DONTWAIT | MSG_NOSIGNAL));
        result->inherited_send_error = result->inherited_send < 0 ? errno : 0;
        _exit(0);
    }
    if (child < 0) { munmap(result, 4096); return 4; }
    int status = 0;
    while (waitpid(child, &status, 0) < 0) if (errno != EINTR) { munmap(result, 4096); return 5; }
    const bool ok = WIFEXITED(status) && WEXITSTATUS(status) == 0 && !result->open_error &&
        result->written == sizeof(target) - 1 && !result->read_error && std::strcmp(result->actual, target) == 0;
    char after[256]{};
    const int parent_error = own_context(after, sizeof(after));
    std::printf("parent_before=%s parent_after=%s parent_read_errno=%d\n", before, after, parent_error);
    std::printf("child_target=%s child_actual=%s open_errno=%d written=%d write_errno=%d read_errno=%d\n",
                target, result->actual, result->open_error, result->written, result->write_error, result->read_error);
    std::printf("transition=%s policy_changes=0 mounts=0 parent_domain_unchanged=%d\n", ok ? "allowed" : "failed",
                !parent_error && std::strcmp(before, after) == 0);
    char received = 0;
    const auto received_count = recv(sockets[0], &received, 1, MSG_DONTWAIT);
    std::printf("inherited_file_read=%d read_errno=%d inherited_socket_send=%d send_errno=%d parent_received=%zd\n",
                result->inherited_read, result->inherited_read_error, result->inherited_send,
                result->inherited_send_error, received_count);
    const bool descriptors_ok = result->inherited_read >= 0 && result->inherited_send == 1 && received_count == 1;
    close(inherited); close(sockets[0]); close(sockets[1]);
    munmap(result, 4096);
    return ok && descriptors_ok && !parent_error && std::strcmp(before, after) == 0 ? 0 : 1;
}
