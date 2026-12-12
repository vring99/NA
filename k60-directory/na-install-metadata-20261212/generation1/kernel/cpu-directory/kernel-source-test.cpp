#include "model-protocol.h"
#include "fixture-child.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <set>
#include <string>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
struct SourceTree { uint32_t version; int32_t root_fd, source_fd; uint32_t reserved; };
constexpr unsigned long attach_source = _IOW(0xBD, 0x0C, SourceTree);
unsigned checks = 0, failures = 0;

/** Keep each failed permission or filesystem assertion visible in the device receipt. */
void check(bool ok, const char *name) {
    ++checks;
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s errno=%d\n", name, errno); }
}

/** Read through an ordinary directory descriptor without a root-side content proxy. */
std::string read_at(int root, const char *path, int &error) {
    const int fd = openat(root, path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { error = errno; return {}; }
    std::string bytes;
    char buffer[4096];
    ssize_t length;
    while ((length = read(fd, buffer, sizeof(buffer))) > 0)
        bytes.append(buffer, static_cast<size_t>(length));
    error = length < 0 ? errno : 0;
    close(fd);
    return bytes;
}

/** Capture the actual getdents sequence, retaining errors rather than treating them as empty directories. */
std::set<std::string> names_at(int root, const char *path, int &error) {
    std::set<std::string> result;
    const int fd = openat(root, path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { error = errno; return result; }
    DIR *dir = fdopendir(fd);
    if (!dir) { error = errno; close(fd); return result; }
    errno = 0;
    while (const auto entry = readdir(dir)) {
        if (std::strcmp(entry->d_name, ".") && std::strcmp(entry->d_name, ".."))
            result.emplace(entry->d_name);
        errno = 0;
    }
    error = errno;
    closedir(dir);
    return result;
}

/** Exercise source forwarding in this caller; the native source remains the permission oracle. */
int run_reader(int tree, int source) {
    std::printf("reader_uid=%u reader_gid=%u real_ART=false\n", getuid(), getgid());
    for (const char *path : {"possible", "present", "cpu0/topology/core_id",
                             "cpu0/cpufreq/cpuinfo_cur_freq", "cpu0/cpufreq/scaling_driver"}) {
        int expected_error = 0, actual_error = 0;
        const auto expected = read_at(source, path, expected_error);
        const auto actual = read_at(tree, path, actual_error);
        check(actual_error == expected_error, ("source errno " + std::string(path)).c_str());
        if (!expected_error)
            check(actual == expected, ("source bytes " + std::string(path)).c_str());
    }
    int error = 0;
    check(read_at(tree, "cpu0/cpu_capacity", error) == "configured-k60\n" && !error,
          "configured value alongside original children");
    read_at(tree, "cpu0/online", error);
    check(error == EACCES, "explicit configured denial");
    read_at(tree, "cpu0/topology/core_siblings_list", error);
    check(error == ENOENT, "configured absence suppresses original");
    int source_error = 0, tree_error = 0;
    auto expected_names = names_at(source, "cpu0", source_error);
    auto actual_names = names_at(tree, "cpu0", tree_error);
    expected_names.insert("cpu_capacity");
    expected_names.insert("online");
    check(source_error == tree_error && !tree_error && expected_names == actual_names,
          "merge original enumeration with values denial and absence");
    for (const char *path : {"cpu0/subsystem", "cpu0/cpufreq", "cpu1/cpufreq"}) {
        char expected[4096], actual[4096];
        const auto wanted = readlinkat(source, path, expected, sizeof(expected));
        const auto source_errno = errno;
        const auto got = readlinkat(tree, path, actual, sizeof(actual));
        std::printf("link=%s native=%.*s actual=%.*s native_length=%zd actual_length=%zd error=%d\n",
                    path, static_cast<int>(std::max<ssize_t>(0, wanted)), expected,
                    static_cast<int>(std::max<ssize_t>(0, got)), actual, wanted, got, got < 0 ? errno : 0);
        check(wanted == got && (wanted >= 0 ? !std::memcmp(expected, actual, static_cast<size_t>(wanted))
                                            : errno == source_errno),
              ("source symlink " + std::string(path)).c_str());
    }
    const int opaque = openat(tree, "cpu0/cpufreq/cpuinfo_cur_freq", O_PATH | O_CLOEXEC);
    check(opaque >= 0, "source denied content permits native O_PATH metadata");
    if (opaque >= 0) {
        struct stat actual{}, expected{};
        check(!fstat(opaque, &actual) &&
              !fstatat(source, "cpu0/cpufreq/cpuinfo_cur_freq", &expected, 0) &&
              actual.st_mode == expected.st_mode && actual.st_uid == expected.st_uid &&
              actual.st_gid == expected.st_gid && actual.st_size == expected.st_size,
              "source metadata keeps native permissions owner and size");
        close(opaque);
    }
    std::printf("SOURCE checks=%u failures=%u\n", checks, failures);
    std::fflush(stdout);
    return failures ? 1 : 0;
}
}

/** Create an owned private fixture, then test live SOURCE calls both before and after dropping DAC identity. */
int main(int argc, char **argv) {
    if ((argc != 2 && argc != 3) || getuid() || unshare(CLONE_NEWNS) ||
        mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 2;
    const int control = open(argv[1], O_RDWR | O_CLOEXEC);
    if (control < 0) return 3;
    if (ioctl(control, NA_CPU_MODEL_BEGIN, 0)) { std::perror("begin"); return 4; }
    for (const auto &entry : {std::pair<const char *, unsigned>{"cpu0/cpu_capacity", NA_CPU_MODEL_VALUE},
                              {"cpu1/cpu_capacity", NA_CPU_MODEL_VALUE},
                              {"cpufreq/policy0/scaling_min_freq", NA_CPU_MODEL_VALUE},
                              {"cpu0/online", NA_CPU_MODEL_DENIED},
                              {"cpu0/topology/core_siblings_list", NA_CPU_MODEL_ABSENT}}) {
        const char *bytes = "configured-k60\n";
        na_cpu_model_record record{NA_CPU_MODEL_VERSION, entry.second,
            static_cast<uint32_t>(std::strlen(entry.first)),
            entry.second == NA_CPU_MODEL_VALUE ? static_cast<uint32_t>(std::strlen(bytes)) : 0,
            reinterpret_cast<uintptr_t>(entry.first),
            entry.second == NA_CPU_MODEL_VALUE ? reinterpret_cast<uintptr_t>(bytes) : 0, {0, 0}};
        if (ioctl(control, NA_CPU_MODEL_ADD, &record)) return 5;
    }
    if (ioctl(control, NA_CPU_MODEL_COMMIT, 0)) { std::perror("commit"); return 6; }
    char folder[] = "/data/local/tmp/na-source-fixture-XXXXXX";
    if (!mkdtemp(folder)) return 7;
    if (mount("na_cpu_directory", folder, "na_cpu_directory",
              MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
              "context=u:object_r:system_file:s0,fscontext=u:object_r:tmpfs:s0")) {
        std::fprintf(stderr, "mount_errno=%d\n", errno); rmdir(folder); return 8;
    }
    const int tree = open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int source = open("/sys/devices/system/cpu", O_PATH | O_DIRECTORY | O_CLOEXEC);
    SourceTree request{NA_CPU_MODEL_VERSION, tree, source, 0};
    const char *configured_only = std::getenv("NA_SOURCE_CONFIG_ONLY");
    na_cpu_model_attach_tree legacy{NA_CPU_MODEL_VERSION, tree, {0, 0}};
    const int result = configured_only && !std::strcmp(configured_only, "1") ?
        ioctl(control, NA_CPU_MODEL_ATTACH_TREE, &legacy) : ioctl(control, attach_source, &request);
    const int attach_error = errno;
    umount2(folder, MNT_DETACH);
    rmdir(folder);
    close(control);
    if (result) {
        std::fprintf(stderr, "SOURCE_ATTACH errno=%d unsupported=%s\n", attach_error,
                     attach_error == ENOTTY ? "true" : "false");
        if (tree >= 0) close(tree);
        if (source >= 0) close(source);
        return 1;
    }
    if (argc == 3) {
        const std::string name = "na.sysfs.fixture." + std::string(argv[2]);
        if (name.size() + 1 >= sizeof(sockaddr_un::sun_path)) return 11;
        const int socket = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (socket < 0) return 12;
        sockaddr_un address{};
        address.sun_family = AF_UNIX;
        std::memcpy(address.sun_path + 1, name.data(), name.size());
        if (connect(socket, reinterpret_cast<sockaddr *>(&address),
                    offsetof(sockaddr_un, sun_path) + name.size() + 1)) {
            std::fprintf(stderr, "ART_CONNECT errno=%d\n", errno);
            close(socket); close(tree); close(source); return 13;
        }
        char control_bytes[CMSG_SPACE(sizeof(int))]{}, marker = 1;
        iovec vector{&marker, 1};
        msghdr message{};
        message.msg_iov = &vector; message.msg_iovlen = 1;
        message.msg_control = control_bytes; message.msg_controllen = sizeof(control_bytes);
        auto header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        std::memcpy(CMSG_DATA(header), &tree, sizeof(tree));
        const auto sent = sendmsg(socket, &message, MSG_NOSIGNAL);
        std::printf("ART_SENT=%zd errno=%d session=%s\n", sent, sent < 0 ? errno : 0, argv[2]);
        if (sent == 1) {
            timeval timeout{30, 0};
            setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            char bytes[4096];
            ssize_t count;
            while ((count = read(socket, bytes, sizeof(bytes))) > 0)
                std::fwrite(bytes, 1, static_cast<size_t>(count), stdout);
            if (count < 0)
                std::fprintf(stderr, "ART_RESULT_READ errno=%d\n", errno);
        }
        close(socket); close(tree); close(source);
        return sent == 1 ? 0 : 14;
    }
    int exit_code = run_reader(tree, source);
    const pid_t parent = getpid();
    const pid_t spawned = fork();
    if (!spawned) {
        checks = failures = 0;
        if (!nativeprofile::cpu_directory::fixture::bind_parent(parent) ||
            setgroups(0, nullptr) || setresgid(65534, 65534, 65534) ||
            setresuid(65534, 65534, 65534)) _exit(10);
        _exit(run_reader(tree, source));
    }
    nativeprofile::cpu_directory::fixture::Child owned(spawned);
    const auto child = owned.wait(15000);
    if (!child.reaped || child.timed_out || !WIFEXITED(child.status) || WEXITSTATUS(child.status)) exit_code = 1;
    close(tree);
    close(source);
    return exit_code;
}
