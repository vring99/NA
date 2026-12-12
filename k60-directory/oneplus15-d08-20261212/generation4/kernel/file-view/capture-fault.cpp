#include <fcntl.h>
#include <cstdarg>
#include <cerrno>
#include <cstdio>
#include <cstring>

static bool np_capture_fault_armed = false;
static unsigned np_capture_fault_count = 0;

/** Inject one actual transient source-open failure immediately before production snapshot capture. */
void np_arm_capture_fault() { np_capture_fault_armed = true; }

extern "C" int __real_open(const char *, int, ...);

/** Keep every other real open unchanged; the production module never links this test wrapper. */
extern "C" int __wrap_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list arguments; va_start(arguments, flags); mode = va_arg(arguments, int); va_end(arguments);
    }
    if (np_capture_fault_armed && (flags & O_DIRECTORY) && !strcmp(path, "/dev/__properties__")) {
#ifndef NA_TEST_CAPTURE_PERSISTENT
        np_capture_fault_armed = false;
#endif
        ++np_capture_fault_count;
        fprintf(stderr, "injected_source_capture_errno=ESTALE\n");
        errno = ESTALE; return -1;
    }
    return __real_open(path, flags, mode);
}

#define NA_TEST_CAPTURE_FAULT
#include "production-gate.cpp"
