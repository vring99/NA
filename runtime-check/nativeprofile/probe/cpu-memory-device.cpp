#include <cstdio>
#include <cerrno>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <android/log.h>
#include "../cpu_memory.hpp"
#define printf(...) __android_log_print(ANDROID_LOG_INFO, "NATIVEPROFILE_CPU_PROBE", __VA_ARGS__)

/** Identify the failing CPU memory operation under the actual Android SELinux domain. */
int main(int argc, char **argv) {
    if (argc == 2) {
        int attribute = open("/proc/self/attr/current", O_WRONLY);
        const int result = attribute < 0 ? -1 : write(attribute, argv[1], strlen(argv[1]));
        printf("setcontext=%d errno=%d\n", result, result < 0 ? errno : 0);
        if (attribute >= 0) close(attribute);
        if (result < 0) return 1;
    }
    char domain[128]{};
    int context = open("/proc/self/attr/current", O_RDONLY);
    if (context >= 0) { read(context, domain, sizeof(domain) - 1); close(context); }
    printf("uid=%u context=%s\n", getuid(), domain);
    const std::string fixture = "processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\nHardware\t: probe\n" + std::string(128, ' ');
    int production = nativeprofile::cpu_memory(fixture);
    printf("production_memory=%d errno=%d verified=%d\n", production, production < 0 ? errno : 0,
        nativeprofile::cpu_memory_matches(production, fixture));
    if (production >= 0) close(production);
    int fd = syscall(SYS_memfd_create, "nativeprofile-cpu-probe", 3U);
    printf("create=%d errno=%d\n", fd, fd < 0 ? errno : 0);
    if (fd < 0) return 1;
    const char data[] = "Hardware\t: probe\n";
    const int written = write(fd, data, sizeof(data) - 1);
    printf("write=%d errno=%d\n", written, written < 0 ? errno : 0);
    int result = fchown(fd, 10274, 10274);
    printf("chown=%d errno=%d\n", result, result < 0 ? errno : 0);
    result = fchmod(fd, 0444);
    printf("chmod=%d errno=%d\n", result, result < 0 ? errno : 0);
    result = fcntl(fd, F_ADD_SEALS, 15);
    printf("seal=%d errno=%d\n", result, result < 0 ? errno : 0);
    close(fd);
    return 0;
}
