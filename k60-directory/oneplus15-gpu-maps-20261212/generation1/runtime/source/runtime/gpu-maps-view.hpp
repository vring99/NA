#pragma once
#include "file-view.hpp"
#include "../file-view/gpu-mapping-paths.h"

namespace nativeprofile::file_view {
/** Stage existing GPU driver/device inodes only; preserve errors and leave unrelated mappings untouched. */
inline int add_gpu_mapping_view(Session &session) {
    int added = 0;
    for (const auto *path : na_gpu_mapping_paths) {
        const int source = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (source < 0) {
            if (errno == ENOENT) continue;
            return -1;
        }
        const bool ready = session.redact_gpu_mapping(source);
        const int error = errno;
        close(source);
        if (!ready) { errno = error; return -1; }
        ++added;
    }
    return added;
}
}
