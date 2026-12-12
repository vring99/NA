// Exercise the production client negotiation with deterministic syscall failures.
#include <algorithm>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include "../runtime/file-view.hpp"

namespace {
constexpr unsigned long stage_command = _IOW(0xB8, 0x16, struct na_file_view_target);
constexpr int space_fd = 701, control_fd = 702, task_fd = 703;
int stage_error, bind_error, commit_error, failures, checks, closed_space, closed_control;
int pidfd_error, namespace_error, cloexec_error, closed_task, proc_opens;
bool published;
std::vector<unsigned long> commands;
na_file_view_target staged{}, bound{};

/** Reset the simulated backend between independent production-client lifetimes. */
void reset_backend(int stage = 0, int bind = 0, int commit = 0) {
    stage_error = stage; bind_error = bind; commit_error = commit;
    closed_space = closed_control = 0; published = false;
    pidfd_error = ENOSYS; namespace_error = cloexec_error = closed_task = proc_opens = 0;
    commands.clear(); staged = {}; bound = {};
}

/** Record each observable contract rather than interpreting an absent route as success. */
void check(bool okay, const char *name) {
    ++checks; if (!okay) ++failures;
    std::printf("%s %s\n", okay ? "PASS" : "FAIL", name);
}

/** Return the kernel-style ioctl error through the normal libc errno contract. */
int result(int error) { if (!error) return 0; errno = error; return -1; }
}

extern "C" int __real_open(const char *, int, ...);
extern "C" int __real_fstat(int, struct stat *);
extern "C" int __real_close(int);
extern "C" int __real_fcntl(int, int, ...);

/** Model optional pidfd support without issuing a real syscall against a fixture PID. */
extern "C" long __wrap_syscall(long command, ...) {
    if (command != SYS_pidfd_open) { errno = ENOSYS; return -1; }
    return pidfd_error ? result(pidfd_error) : task_fd;
}

/** Verify close-on-exec setup and inject a descriptor-setup failure before publication. */
extern "C" int __wrap_fcntl(int fd, int command, ...) {
    va_list args; va_start(args, command); const int value = va_arg(args, int); va_end(args);
    if (fd == space_fd && command == F_SETFD && value == FD_CLOEXEC) return result(cloexec_error);
    return __real_fcntl(fd, command, value);
}

/** Replace only the two production-client opens; unrelated libc operations retain their real behavior. */
extern "C" int __wrap_open(const char *path, int flags, ...) {
    if (!std::strcmp(path, "/proc/24680/ns/mnt")) { ++proc_opens; return space_fd; }
    if (!std::strcmp(path, "/dev/na_file_view")) return control_fd;
    if (flags & O_CREAT) {
        va_list args; va_start(args, flags); const int mode = va_arg(args, int); va_end(args);
        return __real_open(path, flags, mode);
    }
    return __real_open(path, flags);
}

/** Supply a stable namespace inode while leaving unrelated descriptors untouched. */
extern "C" int __wrap_fstat(int fd, struct stat *info) {
    if (fd != space_fd) return __real_fstat(fd, info);
    std::memset(info, 0, sizeof(*info)); info->st_ino = 98765; return 0;
}

/** Count ownership releases without closing unrelated process descriptors. */
extern "C" int __wrap_close(int fd) {
    if (fd == space_fd) { ++closed_space; return 0; }
    if (fd == control_fd) { ++closed_control; return 0; }
    if (fd == task_fd) { ++closed_task; return 0; }
    return __real_close(fd);
}

/** Model only public transaction negotiation; no kernel data or detection result is altered. */
extern "C" int __wrap_ioctl(int fd, unsigned long command, ...) {
    if (fd == task_fd && command == _IO(0xFF, 3)) return namespace_error ? result(namespace_error) : space_fd;
    if (fd != control_fd) { errno = EBADF; return -1; }
    commands.push_back(command);
    va_list args; va_start(args, command);
    int error = 0;
    if (command == stage_command) {
        staged = *va_arg(args, na_file_view_target *); error = stage_error;
    } else if (command == NA_FILE_VIEW_BIND) {
        bound = *va_arg(args, na_file_view_target *); error = bind_error;
    } else if (command == NA_FILE_VIEW_COMMIT) {
        error = commit_error; published = !error;
    } else if (command == NA_FILE_VIEW_STATUS) {
        auto *status = va_arg(args, na_file_view_status *);
        *status = {}; status->version = NA_FILE_VIEW_VERSION; status->active = published;
    } else { error = ENOTTY; }
    va_end(args);
    return result(error);
}

/** Check current/legacy negotiation, refusal handling, descriptor ownership and commit failure. */
int main() {
    using nativeprofile::file_view::Session;
    reset_backend();
    {
        Session session;
        check(session.bind(24680, 12345, 112233), "stage_backend_accepts_exact_target");
        check(commands == std::vector<unsigned long>{stage_command}, "new_backend_uses_stage_without_legacy_scan");
        check(staged.pid == 24680 && staged.uid == 12345 && staged.start_ticks == 112233 &&
              staged.namespace_fd == space_fd && staged.namespace_inode == 98765 &&
              !staged.reserved[0] && !staged.reserved[1], "stage_preserves_complete_identity");
        check(!session.healthy(), "staged_transaction_is_not_reported_active");
        check(session.commit() && session.healthy(), "commit_required_before_client_reports_active");
    }
    check(closed_space == 1 && closed_control == 1, "successful_transaction_releases_both_descriptors_once");
    reset_backend(); pidfd_error = 0;
    {
        Session session;
        check(session.bind(24680, 12345, 112233), "pidfd_backend_accepts_exact_target");
        check(!proc_opens && closed_task == 1, "pidfd_acquisition_avoids_proc_lookup_and_closes_task_fd");
        check(staged.namespace_fd == space_fd && staged.namespace_inode == 98765 &&
              staged.pid == 24680 && staged.uid == 12345 && staged.start_ticks == 112233,
              "pidfd_route_preserves_complete_kernel_identity");
        check(session.commit() && session.healthy(), "pidfd_route_still_requires_commit_and_live_health");
    }
    check(closed_space == 1 && closed_control == 1, "pidfd_transaction_releases_descriptors_once");
    for (const int error : {ENOTTY, EOPNOTSUPP, ENOSYS}) {
        reset_backend(); pidfd_error = 0; namespace_error = error;
        Session session;
        check(session.bind(24680, 12345, 112233) && proc_opens == 1 && closed_task == 1,
              "unsupported_namespace_ioctl_retains_legacy_proc_route");
    }
    for (const int error : {EPERM, EACCES, ESRCH, EINVAL, EMFILE}) {
        reset_backend(); pidfd_error = error;
        Session session;
        check(!session.bind(24680, 12345, 112233) && errno == error && !proc_opens && commands.empty(),
              "pidfd_denial_never_downgrades_to_proc_route");
    }
    for (const int error : {EPERM, EACCES, ESRCH, EINVAL}) {
        reset_backend(); pidfd_error = 0; namespace_error = error;
        Session session;
        check(!session.bind(24680, 12345, 112233) && errno == error && !proc_opens && closed_task == 1 && commands.empty(),
              "namespace_denial_never_downgrades_and_closes_task_fd");
    }
    reset_backend(); pidfd_error = 0; cloexec_error = EIO;
    {
        Session session;
        check(!session.bind(24680, 12345, 112233) && errno == EIO && !proc_opens &&
              closed_task == 1 && closed_space == 1 && commands.empty(),
              "cloexec_failure_closes_unpublished_namespace_without_fallback");
    }
    reset_backend(ENOTTY);
    {
        Session session;
        check(session.bind(24680, 12345, 112233), "old_backend_falls_back_only_when_stage_unknown");
        check(commands == std::vector<unsigned long>{stage_command, NA_FILE_VIEW_BIND}, "old_backend_retains_legacy_bind");
        check(!std::memcmp(&staged, &bound, sizeof(bound)), "legacy_fallback_uses_identical_request");
    }
    check(closed_space == 1 && closed_control == 1, "legacy_transaction_releases_both_descriptors_once");
    for (const int error : {EPERM, ESTALE, EBUSY, EINVAL, EIO, EPROTO}) {
        reset_backend(error);
        Session session;
        check(!session.bind(24680, 12345, 112233) && errno == error, "stage_rejection_preserves_error");
        check(commands == std::vector<unsigned long>{stage_command}, "stage_rejection_never_downgrades_to_legacy");
        check(closed_space == 1 && closed_control == 1 && session.descriptor() < 0,
              "stage_rejection_releases_unpublished_transaction");
        stage_error = 0;
        check(session.bind(24680, 12345, 112233), "failed_session_can_retry_without_leaked_ownership");
    }
    reset_backend(ENOTTY, EBUSY);
    {
        Session session;
        check(!session.bind(24680, 12345, 112233) && errno == EBUSY, "legacy_bind_rejection_preserved");
    }
    check(closed_space == 1 && closed_control == 1, "legacy_failure_releases_descriptors_once");
    reset_backend(0, 0, EBUSY);
    {
        Session session;
        check(session.bind(24680, 12345, 112233), "prepare_commit_failure_case");
        check(!session.commit() && errno == EBUSY && !session.healthy(), "commit_failure_remains_inactive");
        check(std::find(commands.begin(), commands.end(), NA_FILE_VIEW_BIND) == commands.end(),
              "commit_failure_does_not_retry_legacy_bind");
    }
    std::printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
