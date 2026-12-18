#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <fcntl.h>
#include <grp.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/** Exercise the kernel discovery boundary without publishing any CPU data or changing installed state. */
int main(int argc, char **argv) {
    const char *source = argc == 2 ? argv[1] : "/sys/module/na_cpu_provider/parameters/control_name";
    char name[35]{};
    const int fd = open(source, O_RDONLY | O_CLOEXEC);
    const ssize_t length = fd >= 0 ? read(fd, name, sizeof(name)) : -1;
    const bool readable = length == 33 && name[32] == '\n' && strspn(name, "0123456789abcdef") == 32;
    printf("%s: root discovers 32-hex control name errno=%d\n", readable ? "PASS" : "FAIL", errno);
    if (fd >= 0) close(fd);
    if (!readable) return 1;
    struct stat metadata{};
    const bool protected_source = !stat(source, &metadata) && (metadata.st_mode & 0777) == 0400 && metadata.st_uid == 0;
    const std::string control = "/proc/" + std::string(name, 32);
    const bool protected_control = !stat(control.c_str(), &metadata) && (metadata.st_mode & 0777) == 0600 && metadata.st_uid == 0;
    printf("%s: discovery 0400 and control 0600 remain root-owned\n", protected_source && protected_control ? "PASS" : "FAIL");
    const int transferred = open(source, O_RDONLY | O_CLOEXEC);
    const pid_t child = transferred >= 0 ? fork() : -1;
    if (!child) {
        if (setgroups(0, nullptr) || setresgid(10409, 10409, 10409) || setresuid(10409, 10409, 10409)) _exit(2);
        const int foreign_source = open(source, O_RDONLY | O_CLOEXEC);
        const int foreign_control = open(control.c_str(), O_RDWR | O_CLOEXEC);
        const bool denied = foreign_source < 0 && foreign_control < 0 && read(transferred, name, sizeof(name)) < 0;
        if (foreign_source >= 0) close(foreign_source);
        if (foreign_control >= 0) close(foreign_control);
        _exit(denied ? 0 : 3);
    }
    int status = 0;
    const bool private_name = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
    if (transferred >= 0) close(transferred);
    printf("%s: unprivileged open and transferred discovery FD denied\n", private_name ? "PASS" : "FAIL");
    return protected_source && protected_control && private_name ? 0 : 1;
}
