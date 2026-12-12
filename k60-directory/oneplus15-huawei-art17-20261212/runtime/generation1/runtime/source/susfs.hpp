#pragma once
#include <cstdint>
#include <cstring>
#include <string>
#include <sys/syscall.h>
#include <unistd.h>
#include "runtime/susfs-control.hpp"

namespace nativeprofile {
struct CpuBackend { bool available = false; std::string version; bool loadable = false; };

/** Prefer the verified installation ioctl; built-in kernels retain their existing reboot ABI probe. */
inline CpuBackend cpu_backend(int control = -1) {
    np_susfs_control state{};
    const int managed = control >= 0
        ? susfs_control::call_channel(control, NP_SUSFS_CONTROL_QUERY, 0, 0, 0, {}, {}, &state)
        : susfs_control::query(state);
    if (!managed) return {true, "installation-v1", true};
    struct Version { char text[16]; int32_t error; } version{};
    struct Features { char text[8192]; int32_t error; } features{};
    version.error = features.error = 126;
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555e1UL, &version);
    syscall(SYS_reboot, 0xDEADBEEFUL, 0xFAFAFAFAUL, 0x555e2UL, &features);
    version.text[15] = '\0';
    features.text[8191] = '\0';
    CpuBackend result;
    if (version.error == 0) result.version = version.text;
    result.available = result.version.rfind("v2.", 0) == 0 && features.error == 0 &&
        strstr(features.text, "CONFIG_KSU_SUSFS_OPEN_REDIRECT") != nullptr;
    result.loadable = features.error == 0 && strstr(features.text, "SUSFS_LKM_MODULES") != nullptr;
    return result;
}
} // namespace nativeprofile
