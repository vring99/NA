#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <unistd.h>

/** Verify real procfs metadata, seeking and immutable fixture content without modifying any namespace or rule. */
int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/proc/cpuinfo_na_probe";
    std::string expected = "processor\t: 0\nHardware\t: NA procfs fixture\n";
    if (argc > 2) {
        const int source = open(argv[2], O_RDONLY | O_CLOEXEC);
        if (source < 0) return 2;
        char buffer[4096];
        expected.clear();
        ssize_t count;
        while ((count = read(source, buffer, sizeof(buffer))) > 0 && expected.size() <= 65536)
            expected.append(buffer, count);
        close(source);
        if (count < 0 || expected.size() < 128 || expected.size() > 65536) return 2;
    }
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { printf("FAIL open errno=%d path=%s\n", errno, path); return 1; }
    struct stat st{};
    struct statfs fs{};
    std::string bytes(65537, '\0');
    char link[512]{};
    const auto fd_path = "/proc/self/fd/" + std::to_string(fd);
    const bool metadata = fstat(fd, &st) == 0 && fstatfs(fd, &fs) == 0;
    const auto count = read(fd, bytes.data(), bytes.size());
    const bool content = count == static_cast<ssize_t>(expected.size()) && !memcmp(bytes.data(), expected.data(), expected.size());
    const bool seek = lseek(fd, 0, SEEK_SET) == 0 && read(fd, bytes.data(), 10) == 10 && !memcmp(bytes.data(), expected.data(), 10);
    const auto length = readlink(fd_path.c_str(), link, sizeof(link) - 1);
    const bool pass = metadata && content && seek && st.st_size == 0 && fs.f_type == 0x9fa0 &&
                      (st.st_mode & 0777) == 0444 && st.st_uid == 0 && st.st_nlink == 1;
    printf("%s uid=%d size=%lld fs=0x%lx mode=%o owner=%u nlink=%lu content=%d seek=%d fd_path=%s\n",
           pass ? "PASS" : "FAIL", getuid(), (long long)st.st_size, (unsigned long)fs.f_type,
           st.st_mode & 0777, st.st_uid, (unsigned long)st.st_nlink, content, seek, length >= 0 ? link : "unavailable");
    close(fd);
    return pass ? 0 : 1;
}
