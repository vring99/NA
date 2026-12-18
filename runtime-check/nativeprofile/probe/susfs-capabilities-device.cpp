#include <cstdio>
#include <cstring>
#include <cstdint>
#include <initializer_list>
#include <sys/syscall.h>
#include <unistd.h>

/** Query existing SUSFS features without registering rules, changing global flags, or loading a kernel module. */
int main() {
    if (geteuid() != 0) return 2;
    struct Version { char text[16]; int32_t error; } version{};
    struct Features { char text[8192]; int32_t error; } features{};
    struct Version variant{};
    version.error = variant.error = features.error = 126;
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555e1UL, &version);
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555e2UL, &features);
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555e3UL, &variant);
    version.text[15] = variant.text[15] = features.text[8191] = 0;
    printf("version=%s result=%d variant=%s result=%d features_result=%d\n", version.text, version.error, variant.text, variant.error, features.error);
    if (features.error == 0) {
        for (const char *key : {"CONFIG_KSU_SUSFS_SUS_KSTAT", "CONFIG_KSU_SUSFS_OPEN_REDIRECT", "CONFIG_KSU_SUSFS_SUS_MOUNT"})
            printf("%s=%d\n", key, strstr(features.text, key) != nullptr);
    }
    printf("kstat_proc_interface=%d\n", access("/proc/susfs_kstat", F_OK) == 0);
    return version.error || features.error ? 1 : 0;
}
