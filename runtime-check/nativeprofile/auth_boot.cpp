#include "cache.hpp"

/** Dispatch local operations; program verification never initializes state or starts the config service. */
extern "C" __attribute__((visibility("default"))) int nativeprofile_boot_auth(const char *module, int for_config) {
    if (!module || module[0] != '/') return 3;
    if (for_config == 17) {
        std::string error;
        return nativeprofile::auth::verify_manifest(module, error) ? 0 : 3;
    }
    if (for_config == 16) return nativeprofile::cache::install(module);
    if (for_config >= 2 && for_config <= 14) return nativeprofile::cache::defaults(module,(for_config&4)!=0,(for_config&8)!=0);
    return nativeprofile::cache::run(module,for_config==1);
}
