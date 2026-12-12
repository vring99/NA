#pragma once
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace source_probe {
struct Span { off_t offset; std::string bytes; };
struct Image { off_t size = 0; std::vector<Span> spans; uint64_t bytes_read = 0; };

/** Compare exact recorded ranges; allocation-layout changes conservatively invalidate the snapshot too. */
inline bool same_image(const Image &left, const Image &right) {
    if (left.size != right.size || left.spans.size() != right.spans.size()) return false;
    for (size_t index = 0; index < left.spans.size(); ++index)
        if (left.spans[index].offset != right.spans[index].offset || left.spans[index].bytes != right.spans[index].bytes) return false;
    return true;
}

/** Read an exact bounded range, rejecting EOF/errors and tolerating interrupted/partial positional reads. */
inline bool read_span(int fd, off_t first, off_t last, Image &image) {
    Span span{first, std::string(static_cast<size_t>(last - first), '\0')};
    size_t position = 0;
    while (position < span.bytes.size()) {
        const auto count = pread(fd, span.bytes.data() + position, span.bytes.size() - position, first + position);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        position += count; image.bytes_read += count;
    }
    image.spans.push_back(std::move(span));
    return true;
}

/** Retry an interrupted extent query without converting unexpected filesystem errors into valid holes. */
inline off_t seek_extent(int fd, off_t position, int mode) {
    off_t result;
    do { result = lseek(fd, position, mode); } while (result < 0 && errno == EINTR);
    return result;
}

/** Capture exact allocated ranges; unknown extent support uses a full read and other errors discard the snapshot.
 *  This samples content, not an atomic transaction with arbitrary concurrent mmap writers. */
inline bool capture_image(int fd, Image &output) {
    output = {};
    struct stat before{}, after{};
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_size < 0 || before.st_size > 4 * 1024 * 1024) return false;
    Image candidate;
    candidate.size = before.st_size;
    off_t position = 0;
    while (position < candidate.size) {
        const off_t data = seek_extent(fd, position, SEEK_DATA);
        if (data < 0 && errno == ENXIO) break;
        int failure = data < 0 ? errno : 0;
        off_t hole = -1;
        if (!failure) {
            if (data < position || data >= candidate.size) { errno = EIO; return false; }
            hole = seek_extent(fd, data, SEEK_HOLE);
            if (hole < 0) failure = errno;
        }
        if (failure) {
            if (failure != EINVAL && failure != EOPNOTSUPP && failure != ENOSYS) { errno = failure; return false; }
            candidate.spans.clear();
            if (!read_span(fd, 0, candidate.size, candidate)) return false;
            break;
        }
        if (hole <= data) { errno = EIO; return false; }
        const off_t end = hole < candidate.size ? hole : candidate.size;
        if (!read_span(fd, data, end, candidate)) return false;
        position = end;
    }
    if (fstat(fd, &after) || before.st_size != after.st_size) return false;
    output = std::move(candidate);
    return true;
}

/** Compare one retained extent using bounded stack storage, tolerating interrupted and short positional reads. */
inline bool matches_span(int fd, const Span &expected) {
    char buffer[8192];
    size_t position = 0;
    while (position < expected.bytes.size()) {
        const size_t remaining = expected.bytes.size() - position;
        const size_t requested = remaining < sizeof(buffer) ? remaining : sizeof(buffer);
        const auto count = pread(fd, buffer, requested, expected.offset + position);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0 || static_cast<size_t>(count) > requested ||
            memcmp(buffer, expected.bytes.data() + position, static_cast<size_t>(count))) return false;
        position += static_cast<size_t>(count);
    }
    return true;
}

/** Compare every byte and allocated extent without constructing another image; caller brackets metadata and labels. */
inline bool matches_image(int fd, const Image &expected) {
    if (fd < 0 || expected.size < 0 || expected.size > 4 * 1024 * 1024) return false;
    off_t position = 0;
    size_t index = 0;
    while (position < expected.size) {
        const off_t data = seek_extent(fd, position, SEEK_DATA);
        if (data < 0 && errno == ENXIO) break;
        int failure = data < 0 ? errno : 0;
        off_t hole = -1;
        if (!failure) {
            if (data < position || data >= expected.size) return false;
            hole = seek_extent(fd, data, SEEK_HOLE);
            if (hole < 0) failure = errno;
        }
        if (failure) {
            if (failure != EINVAL && failure != EOPNOTSUPP && failure != ENOSYS) return false;
            return expected.spans.size() == 1 && expected.spans[0].offset == 0 &&
                expected.spans[0].bytes.size() == static_cast<size_t>(expected.size) && matches_span(fd, expected.spans[0]);
        }
        if (hole <= data || index >= expected.spans.size()) return false;
        const off_t end = hole < expected.size ? hole : expected.size;
        const auto &span = expected.spans[index++];
        if (span.offset != data || span.bytes.size() != static_cast<size_t>(end - data) || !matches_span(fd, span)) return false;
        position = end;
    }
    return index == expected.spans.size();
}
} // namespace source_probe
