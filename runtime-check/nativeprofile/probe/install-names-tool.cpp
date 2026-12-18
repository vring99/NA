#include "install_names.hpp"
#include <cstdio>
#include <cstring>

/** Create or read an isolated test installation using production entropy, permissions, serialization and binding. */
int main(int argc, char **argv) {
    using namespace nativeprofile;
    if (argc != 3 || geteuid() || (strcmp(argv[1], "create") && strcmp(argv[1], "show"))) return 2;
    const std::string directory = argv[2];
    if (!install_names::directory_allowed(directory)) return 3;
    std::string key = auth::read_regular(directory + "/test.key", 32), error;
    auth::WipeString wipe(key);
    if (!strcmp(argv[1], "create")) {
        if (key.empty() && (!auth::random_bytes(32, key) || !auth::atomic_write(directory, "test.key", key))) return 4;
        if (!install_names::ensure(directory, key, error, true)) return 5;
    }
    install_names::Names state;
    if (!install_names::load_with_key(directory, key, state, error)) return 6;
    printf("install_id=%s\n", state.install_id.c_str());
    for (size_t role = 0; role < install_names::RoleCount; ++role)
        printf("%s=%s\n", install_names::kRoles[role], state.values[role].c_str());
    return 0;
}
