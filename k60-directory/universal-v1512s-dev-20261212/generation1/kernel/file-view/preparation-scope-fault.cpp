#include <cerrno>
#include <cstdio>
#include <cstring>
#include <dirent.h>

static bool np_unmodified_enumeration_blocked = false;

/** Restrict this test's preparation to the already selected areas, leaving earlier profile selection unchanged. */
void np_block_unmodified_enumeration() { np_unmodified_enumeration_blocked = true; }

extern "C" DIR *__real_opendir(const char *);

/** Deny unrelated source enumeration only in this test executable, preserving all real selected-file operations. */
extern "C" DIR *__wrap_opendir(const char *path) {
    if (np_unmodified_enumeration_blocked && !strcmp(path, "/dev/__properties__")) {
        fprintf(stderr, "unmodified_property_enumeration_denied\n");
        errno = EACCES;
        return nullptr;
    }
    return __real_opendir(path);
}

#define NA_TEST_UNMODIFIED_ENUMERATION
#include "production-gate.cpp"
