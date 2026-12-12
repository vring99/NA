#pragma once
#include "file-view.hpp"
#include "../file-view/gpu-mapping-paths.h"

namespace nativeprofile::file_view {
/** Stage exact existing GPU inodes and optional device metadata privacy, preserving genuine driver operations. */
inline int add_gpu_mapping_view(Session &session) {
    int added = 0;
    const bool device_metadata = session.supports_gpu_device_metadata();
    for (const auto *path : na_gpu_mapping_paths) {
        const int source = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
        if (source < 0) {
            if (errno == ENOENT) continue;
            return -1;
        }
        struct stat info{};
        const bool observed = fstat(source, &info) == 0;
        const bool ready = observed && (device_metadata && S_ISCHR(info.st_mode) ?
            session.redact_gpu_device_metadata(source) : session.redact_gpu_mapping(source));
        const int error = errno;
        close(source);
        if (!ready) { errno = error; return -1; }
        ++added;
    }
    return added;
}
}
