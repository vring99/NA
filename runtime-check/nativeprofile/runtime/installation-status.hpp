#pragma once
#include "install_names.hpp"
#include "susfs-control.hpp"
#include <cstdio>

namespace nativeprofile::installation_status {
/** Emit authenticated basename fields for boot consumers; no shell code is produced. */
inline int names(const std::string &module) {
    if (geteuid() != 0) return 3;
    install_names::Names state;
    std::string error;
    if (!install_names::load(module, state, error)) return 1;
    printf("install_id=%s\n", state.install_id.c_str());
    for (size_t role = 0; role < state.role_count(); ++role)
        printf("%s=%s\n", install_names::kRoles[role], state.values[role].c_str());
    return 0;
}

/** Query or retire the current installation through the same permission-checked protocol. */
inline int control(bool clear) {
    if (geteuid() != 0) return 3;
    std::string error;
    if (!auth::verify_manifest(install_names::kModule, error)) {
        puts("install_control=unavailable integrity_failed");
        return 1;
    }
    np_susfs_control state{};
    const int result = clear ? susfs_control::clear_install() : susfs_control::query(state);
    if (result) {
        printf("install_control=unavailable error=%d\n", result);
        return 1;
    }
    if (clear) puts("install_rules=cleared");
    else printf("install_control=ready live=%u allocated=%u readers=%u capabilities=%u\n",
                state.live, state.allocated, state.readers, state.capabilities);
    return 0;
}

/** Report the installation and actual registered objects without changing kernel or configuration state. */
inline int identity() {
    if (geteuid() != 0) return 3;
    const auto *state = install_names::current();
    if (!state) { puts("install_identity=invalid"); return 1; }
    puts("install_identity=valid config_key_binding=verified");
    printf("install_id=%s\n", state->install_id.c_str());
    for (size_t role = 0; role <= install_names::ModuleSusfs; ++role) {
        const auto path = "/sys/module/" + state->values[role];
        printf("%s=%s present=%d\n", install_names::kRoles[role],
               state->values[role].c_str(), access(path.c_str(), F_OK) == 0);
    }
    for (const auto role : {install_names::DeviceFileView, install_names::DeviceNamespace, install_names::DeviceSusfs}) {
        const auto path = state->device(role);
        struct stat info{};
        const bool present = !lstat(path.c_str(), &info) && S_ISCHR(info.st_mode);
        printf("%s=%s present=%d\n", install_names::kRoles[role], state->value(role).c_str(), present);
    }
    if (state->directory_roles) {
        const auto module = "/sys/module/" + state->value(install_names::ModuleCpuDirectory);
        const auto device = state->device(install_names::DeviceCpuDirectory);
        struct stat info{};
        printf("module_cpu_directory=%s present=%d\n", state->value(install_names::ModuleCpuDirectory).c_str(),
            access(module.c_str(), F_OK) == 0);
        printf("device_cpu_directory=%s present=%d\n", state->value(install_names::DeviceCpuDirectory).c_str(),
            !lstat(device.c_str(), &info) && S_ISCHR(info.st_mode));
    }
    return 0;
}
} // namespace nativeprofile::installation_status
