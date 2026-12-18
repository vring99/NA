#include "runtime/cpu-source-access.hpp"
#include <cstdio>
#include <fstream>
#include <sys/syscall.h>

/** Check initialization prerequisites in this process; never mount, replace data or alter policy. */
int main() {
    std::ifstream input("/proc/self/attr/current");
    std::string context;
    std::getline(input, context, '\0');
    while (!context.empty() && context.back() == '\n') context.pop_back();
    std::printf("uid=%u euid=%u context=%s\n", getuid(), geteuid(), context.c_str());

    const int source = open("/sys/devices/system/cpu", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int source_error = source < 0 ? errno : 0;
    std::printf("source_open=%s errno=%d\n", source >= 0 ? "ok" : "failed", source_error);
    {
        nativeprofile::cpu_filesystem::SourceAccess access(source, context);
        std::printf("source_api=%s stage=%s detail=%s\n", access.ready() ? "ready" : "unavailable",
                    access.initialization_stage(), access.initialization_error().c_str());
    }
    if (source >= 0) close(source);

    const int fuse = open("/dev/fuse", O_RDWR | O_CLOEXEC);
    const int fuse_error = fuse < 0 ? errno : 0;
    std::printf("fuse_open=%s errno=%d\n", fuse >= 0 ? "ok" : "failed", fuse_error);
    if (fuse >= 0) close(fuse);
#if defined(SYS_pidfd_open)
    const int owner = static_cast<int>(syscall(SYS_pidfd_open, getpid(), 0));
    const int owner_error = owner < 0 ? errno : 0;
    std::printf("self_pidfd=%s errno=%d\n", owner >= 0 ? "ok" : "failed", owner_error);
    if (owner >= 0) close(owner);
#endif
    std::puts("scope=independent_process_control mounts=0 policy_changes=0");
    return 0;
}
