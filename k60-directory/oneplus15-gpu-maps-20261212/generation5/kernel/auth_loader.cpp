#include <dlfcn.h>
#include <unistd.h>
#include <limits.h>
#include <cstring>
#include <string>

/** Locate only the sibling SO and dispatch installation, read-only program verification or local service modes. */
int main(int argc, char **argv) {
    if (geteuid() != 0) return 3;
    const bool installing = argc == 2 && !strcmp(argv[1], "--install-init");
    const bool for_config = argc == 2 && !strcmp(argv[1], "--for-config");
    const bool verify_program = argc == 2 && !strcmp(argv[1], "--verify-program");
    const bool defaults = argc == 4 && !strcmp(argv[1], "--install-defaults") &&
        (!strcmp(argv[2],"true") || !strcmp(argv[2],"false")) && (!strcmp(argv[3],"true") || !strcmp(argv[3],"false"));
    if (argc != 1 && !for_config && !defaults && !installing && !verify_program) return 3;
    char executable[PATH_MAX]{};
    const auto size = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (size <= 0 || size >= sizeof(executable) - 1) return 3;
    const std::string path(executable, size);
    const auto bin = path.rfind("/bin/");
    if (bin == std::string::npos) return 3;
    const auto module = path.substr(0, bin);
#if defined(__aarch64__)
    const auto library = module + "/zygisk/arm64-v8a.so";
#else
    const auto library = module + "/zygisk/armeabi-v7a.so";
#endif
    void *handle = dlopen(library.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle) return 3;
    auto entry = reinterpret_cast<int (*)(const char *, int)>(dlsym(handle, "nativeprofile_boot_auth"));
    const int mode=verify_program?17:installing?16:defaults?2+(!strcmp(argv[2],"true")?4:0)+(!strcmp(argv[3],"true")?8:0):for_config?1:0;
    const int result = entry ? entry(module.c_str(), mode) : 3;
    dlclose(handle); return result;
}
