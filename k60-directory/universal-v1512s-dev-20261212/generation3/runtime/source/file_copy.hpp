#pragma once
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nativeprofile {

/** Copy an exact byte interval with positional I/O, tolerating interrupted and partial transfers. */
inline bool copy_file_interval(int input, int output, off_t begin, off_t end) {
    char buffer[16384];
    while (begin < end) {
        const size_t size = end - begin < static_cast<off_t>(sizeof(buffer)) ?
                            static_cast<size_t>(end - begin) : sizeof(buffer);
        const ssize_t count = pread(input, buffer, size, begin);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        ssize_t written = 0;
        while (written < count) {
            const ssize_t part = pwrite(output, buffer + written, count - written, begin + written);
            if (part < 0 && errno == EINTR) continue;
            if (part <= 0) return false;
            written += part;
        }
        begin += count;
    }
    return true;
}

/** Reproduce a regular file exactly while preserving holes; unsupported extent queries use a full copy. */
inline bool copy_file_exact(int input, int output, off_t size) {
    struct stat source{}, target{};
    if (size < 0 || fstat(input, &source) || fstat(output, &target) ||
        !S_ISREG(source.st_mode) || !S_ISREG(target.st_mode) || source.st_size != size ||
        (source.st_dev == target.st_dev && source.st_ino == target.st_ino)) return false;
    if (ftruncate(output, 0) || ftruncate(output, size)) return false;
    off_t position = 0;
    bool copied = true;
    while (position < size) {
        const off_t data = lseek(input, position, SEEK_DATA);
        if (data < 0 && errno == ENXIO) break;
        const int data_error = errno;
        const off_t hole = data >= 0 && data < size ? lseek(input, data, SEEK_HOLE) : -1;
        const int extent_error = data < 0 ? data_error : errno;
        if (data < 0 || (data < size && hole < 0)) {
            if (extent_error == EINVAL || extent_error == EOPNOTSUPP || extent_error == ENOSYS)
                copied = copy_file_interval(input, output, 0, size);
            else copied = false;
            break;
        }
        if (data >= size) break;
        if (data < position || hole <= data) { copied = false; break; }
        const off_t end = hole < size ? hole : size;
        if (!copy_file_interval(input, output, data, end)) { copied = false; break; }
        position = end;
    }
    return copied && fstat(input, &source) == 0 && source.st_size == size;
}

} // namespace nativeprofile
