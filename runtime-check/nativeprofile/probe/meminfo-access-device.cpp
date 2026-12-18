#define NATIVEPROFILE_STANDALONE
#define main unused_nativeprofile_main
#include "runtime.cpp"
#undef main
#include <grp.h>

/** Share outcomes across worker/app domains without granting either access to the caller's output pipe. */
struct AccessResult { int applied, reader, error, metadata_stage; };
static AccessResult *access_result;
static bool fail_label;
extern "C" int __real_fchown(int, uid_t, gid_t);
extern "C" int __real_fchmod(int, mode_t);
extern "C" int __real_fsetxattr(int, const char *, const void *, size_t, int);

/** Retain the real failing ownership operation across the worker's domain transition. */
extern "C" int __wrap_fchown(int fd, uid_t uid, gid_t gid) {
    const int result = __real_fchown(fd, uid, gid);
    if (result && access_result) { access_result->metadata_stage = 1; access_result->error = errno; }
    return result;
}

/** Retain the real failing mode operation without simulating or changing the syscall result. */
extern "C" int __wrap_fchmod(int fd, mode_t mode) {
    const int result = __real_fchmod(fd, mode);
    if (result && access_result) { access_result->metadata_stage = 2; access_result->error = errno; }
    return result;
}

/** Retain the exact real label failure so diagnostics distinguish relabel permissions from filesystem association. */
extern "C" int __wrap_fsetxattr(int fd, const char *name, const void *value, size_t size, int flags) {
    int result;
    if (fail_label) { errno = EACCES; result = -1; }
    else result = __real_fsetxattr(fd, name, value, size, flags);
    if (result && access_result) { access_result->metadata_stage = 3; access_result->error = errno; }
    return result;
}

/** Verify the production meminfo view and its original metadata under an actual app UID/domain in a private clone. */
int main(int argc, char **argv) {
    if ((argc != 3 && argc != 4) || getuid() || atoi(argv[1]) < 10000) return 77;
    fail_label = argc == 4 && !strcmp(argv[3], "--fail-label");
    if (argc == 4 && !fail_label) return 77;
    const uid_t uid = atoi(argv[1]);
    const std::string domain = argv[2];
    if (domain.rfind("u:r:untrusted_app", 0) != 0) return 78;
    struct stat original{}, isolated{}, before{};
    char original_label[256]{}, bound_label[256]{};
    const auto label_size = getxattr("/proc/meminfo", "security.selinux", original_label, sizeof(original_label));
    if (label_size <= 0 || stat("/proc/meminfo", &original) || stat("/proc/self/ns/mnt", &before)) return 79;
    const auto original_bytes = read_stream("/proc/meminfo");
    const auto original_total = original_bytes.substr(0, original_bytes.find('\n') + 1);
    if (unshare(CLONE_NEWNS) || stat("/proc/self/ns/mnt", &isolated) || before.st_ino == isolated.st_ino ||
        mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 80;
    auto *result = static_cast<AccessResult *>(mmap(nullptr, sizeof(AccessResult), PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (result == MAP_FAILED) return 81;
    access_result = result;
    const pid_t worker = fork();
    if (worker == 0) {
        NamespaceRequest request{}; request.pid = getpid();
        std::string retained;
        if (prepare_mount_worker() <= 0) _exit(82);
        result->applied = mask_meminfo(request, retained);
        if (!release_meminfo_source(retained)) _exit(83);
        _exit(result->applied ? 0 : 84);
    }
    int status = 0;
    if (worker <= 0 || waitpid(worker, &status, 0) != worker || !WIFEXITED(status) ||
        (WEXITSTATUS(status) != 0 && !(fail_label && WEXITSTATUS(status) == 84))) {
        printf("worker_status=%d applied=%d metadata_stage=%d errno=%d\n", status, result->applied, result->metadata_stage, result->error);
        return 85;
    }
    struct stat bound{};
    const auto bound_size = getxattr("/proc/meminfo", "security.selinux", bound_label, sizeof(bound_label));
    const bool metadata = stat("/proc/meminfo", &bound) == 0 && original.st_uid == bound.st_uid &&
        original.st_gid == bound.st_gid && (original.st_mode & 0777) == (bound.st_mode & 0777);
    const bool label = label_size == bound_size && !memcmp(original_label, bound_label, label_size);
    const auto source = "/dev/.na_mem_" + std::to_string(worker) + "_" + std::to_string(worker);
    const bool cleaned = access(source.c_str(), F_OK) != 0 && errno == ENOENT;
    const bool unchanged = original.st_dev == bound.st_dev && original.st_ino == bound.st_ino;
    const pid_t reader = fork();
    if (reader == 0) {
        const int context = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
        if (context < 0 || setgroups(0, nullptr) || setresgid(uid, uid, uid) || setresuid(uid, uid, uid) ||
            write(context, domain.data(), domain.size()) != static_cast<ssize_t>(domain.size())) _exit(86);
        close(context);
        errno = 0;
        const auto bytes = read_stream("/proc/meminfo");
        result->error = errno;
        result->reader = bytes.rfind(fail_label ? original_total : "MemTotal:        7900000 kB\n", 0) == 0;
        _exit(0);
    }
    if (reader <= 0 || waitpid(reader, &status, 0) != reader || !WIFEXITED(status) || WEXITSTATUS(status)) return 87;
    printf("fail_label=%d applied=%d original_label=%s bound_label=%s labels_match=%d metadata_match=%d app_read=%d errno=%d cleaned=%d original_inode=%d private_namespace=%llu\n",
        fail_label, result->applied, original_label, bound_label, label, metadata, result->reader, result->error, cleaned, unchanged,
        static_cast<unsigned long long>(isolated.st_ino));
    return label && metadata && result->reader && cleaned && (!fail_label || (!result->applied && unchanged)) ? 0 : 1;
}
