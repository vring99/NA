#define NATIVEPROFILE_STANDALONE
#define main nativeprofile_standalone_main
#include "runtime.cpp"
#undef main

/** Write one fixture file inside the staged directory and confirm it reads back unchanged. */
static bool write_fixture(const std::string &path, const std::string &bytes) {
    const int fd = open(path.c_str(), O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    const bool written = write(fd, bytes.data(), bytes.size()) == static_cast<ssize_t>(bytes.size());
    close(fd);
    return written && read_stream(path.c_str()) == bytes;
}

/** Exercise a fresh /dev directory under the real worker policy without preparing it from the root domain. */
int main() {
    if (getuid() != 0) return 2;
    char directory[] = "/dev/nativeprofile-stage-test-XXXXXX";
    if (!mkdtemp(directory)) return 3;
    const auto nested = std::string(directory) + "/app";
    const auto cpu = nested + "/cpuinfo";
    const pid_t child = fork();
    if (child == 0) {
        const int entered = prepare_mount_worker();
        bool ok = entered > 0;
        for (const auto &path : {std::string(directory), nested, nested}) {
            if (!ok) break;
            char before[256]{};
            getxattr(path.c_str(), "security.selinux", before, sizeof(before) - 1);
            errno = 0;
            ok = stage_directory(path.c_str());
            const int error = errno;
            char after[256]{};
            getxattr(path.c_str(), "security.selinux", after, sizeof(after) - 1);
            printf("stage ok=%d errno=%d before=%s after=%s\n", ok, error, before, after);
            ok = ok && strcmp(after, "u:object_r:system_file:s0") == 0;
        }
        const std::string bytes = "processor\t: 0\nHardware\t: staging-test\n";
        if (ok) ok = write_fixture(cpu, bytes);
        printf("worker=%d fresh_directory_and_cpu=%s\n", entered, ok ? "PASS" : "FAIL");
        fflush(stdout);
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    if (child > 0) while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    unlink(cpu.c_str());
    rmdir(nested.c_str());
    rmdir(directory);
    return child > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : 4;
}
