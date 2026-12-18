#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/** Attempt one complete control write with a fresh offset so each rejection is attributed to payload validation. */
static bool write_cpu(const std::string &bytes, int expected_errno) {
    const int fd = open("/proc/cpuinfo_na_probe_ctl", O_WRONLY | O_CLOEXEC);
    if (fd < 0) { printf("control_open errno=%d\n", errno); return false; }
    const ssize_t count = write(fd, bytes.data(), bytes.size());
    const int error = errno;
    close(fd);
    const bool pass = expected_errno ? count == -1 && error == expected_errno : count == static_cast<ssize_t>(bytes.size());
    printf("control_write size=%zu count=%zd errno=%d expected_errno=%d pass=%d\n",
           bytes.size(), count, count < 0 ? error : 0, expected_errno, pass);
    return pass;
}

/** Exercise real KO input validation and one-shot immutability using the existing app's decrypted memory FD only. */
int main(int argc, char **argv) {
    setbuf(stdout, nullptr);
    if (geteuid() || argc != 2) return 2;
    const int source = open(argv[1], O_RDONLY | O_CLOEXEC);
    struct stat st{};
    if (source < 0 || fstat(source, &st) || !S_ISREG(st.st_mode) || st.st_size < 128 || st.st_size > 65536) return 3;
    std::string data(st.st_size, '\0');
    const auto count = pread(source, data.data(), data.size(), 0);
    close(source);
    if (count != static_cast<ssize_t>(data.size()) || data.find('\0') != std::string::npos) return 4;
    if (!write_cpu("x", EINVAL) || !write_cpu(std::string(65537, 'x'), EINVAL) ||
        !write_cpu(std::string(128, '\0'), EINVAL) || !write_cpu(data, 0) || !write_cpu(data, EBUSY)) return 5;
    const pid_t child = fork();
    if (!child) {
        if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000)) _exit(2);
        const int control = open("/proc/cpuinfo_na_probe_ctl", O_WRONLY | O_CLOEXEC);
        if (control >= 0) { close(control); _exit(1); }
        _exit(errno == EACCES || errno == EPERM ? 0 : 3);
    }
    int status = 0;
    const bool blocked = child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status);
    printf("nonroot_control_denied=%d\n", blocked);
    if (!blocked) return 6;
    const pid_t reader = fork();
    if (!reader) {
        if (setresgid(10000, 10000, 10000) || setresuid(10000, 10000, 10000)) _exit(2);
        const int fd = open("/proc/cpuinfo_na_probe", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) { close(fd); _exit(1); }
        _exit(errno == EACCES || errno == EPERM ? 0 : 3);
    }
    status = 0;
    const bool reader_blocked = reader > 0 && waitpid(reader, &status, 0) == reader && WIFEXITED(status) && !WEXITSTATUS(status);
    printf("non_target_data_denied=%d\n", reader_blocked);
    return reader_blocked ? 0 : 7;
}
