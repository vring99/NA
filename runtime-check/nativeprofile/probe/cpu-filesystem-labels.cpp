#include <cerrno>
#include <cstdio>
#include <dlfcn.h>
#include <fstream>
#include <string>
#include "../json.hpp"

/** Query the installed policy for the exact independent CPU-tree labels without changing policy, labels or caller identity. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    const std::string app = argv[1];
    if (app.rfind("u:r:untrusted_app", 0) != 0 || app.size() > 255 ||
        app.find('\n') != std::string::npos) return 3;
    std::ifstream input("/proc/self/attr/current");
    std::string current;
    std::getline(input, current, '\0');
    while (!current.empty() && current.back() == '\n') current.pop_back();
    if (current.rfind("u:r:", 0) != 0) return 4;
    void *library = dlopen("libselinux.so", RTLD_NOW | RTLD_LOCAL);
    if (!library) return 5;
    using Check = int (*)(const char *, const char *, const char *, const char *, void *);
    const auto check = reinterpret_cast<Check>(dlsym(library, "selinux_check_access"));
    if (!check) { dlclose(library); return 6; }
    auto queries = nlohmann::ordered_json::array();
    for (const char *type : {"system_file", "sysfs", "tmpfs", "fuse"}) {
        const std::string target = std::string("u:object_r:") + type + ":s0";
        for (const char *permission : {"getattr", "mount", "relabelfrom", "relabelto", "associate"}) {
            const std::string source = std::string(permission) == "getattr" ? app :
                std::string(permission) == "associate" ? "u:object_r:system_file:s0" : current;
            errno = 0;
            const int result = check(source.c_str(), target.c_str(), "filesystem", permission, nullptr);
            const int error = errno;
            queries.push_back({{"source", source}, {"target", target}, {"class", "filesystem"},
                {"permission", permission}, {"result", result}, {"errno", error}});
        }
    }
    const auto output = nlohmann::ordered_json({{"current", current}, {"app", app},
        {"policy_changed", false}, {"queries", queries}}).dump(2);
    std::puts(output.c_str());
    dlclose(library);
    return 0;
}
