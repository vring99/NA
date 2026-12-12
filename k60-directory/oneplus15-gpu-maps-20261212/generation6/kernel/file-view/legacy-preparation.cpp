#include <cerrno>
#include <cstring>
#include <unistd.h>

extern "C" int __real_access(const char *, int);

/** Simulate a missing optional backend only inside this test, keeping the real loaded driver untouched. */
extern "C" int __wrap_access(const char *path, int mode) {
    if (!strcmp(path, "/dev/na_file_view")) { errno = ENOENT; return -1; }
    return __real_access(path, mode);
}

#define NA_TEST_LEGACY_PREPARATION
#include "production-gate.cpp"
