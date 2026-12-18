#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iterator>
#include <string>
#include <vector>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

namespace fixture {
struct Call { std::string operation, source, target; };
std::vector<Call> calls;
int fail_at = 0, injected_errno = 0, checks = 0;
bool reject_rollback = false;

/** Record simulated operations and change errno during cleanup to test diagnostic retention. */
int operation(const char *name, const char *source, const char *target) {
    calls.push_back({name, source ? source : "", target ? target : ""});
    errno = EDOM;
    if (static_cast<int>(calls.size()) == fail_at) { errno = injected_errno; return -1; }
    if (reject_rollback) { errno = EBUSY; return -1; }
    return 0;
}

/** Simulate creation without touching the host filesystem. */
char *make_directory(char *path) { return operation("mkdtemp", nullptr, path) ? nullptr : path; }
/** Simulate a transaction directory syscall. */
int make_child(const char *path, unsigned) { return operation("mkdir", nullptr, path); }
/** Record mount moves without invoking any real mount operation. */
int move_mount(const char *source, const char *target, const char *, unsigned long, const void *) {
    return operation("mount", source, target);
}
/** Simulate detachment while deliberately clobbering errno. */
int detach_mount(const char *path, int) { return operation("umount2", nullptr, path); }
/** Simulate removal of a transaction-owned directory. */
int remove_directory(const char *path) { return operation("rmdir", nullptr, path); }

/** Fail with a useful assertion label even in optimized host builds. */
void require(bool condition, const char *label) {
    if (!condition) { std::cerr << "FAIL: " << label << '\n'; std::exit(1); }
}
}

// Substitute only the OS boundary; execute the production parser and transaction code verbatim.
#define mkdtemp fixture::make_directory
#define mkdir fixture::make_child
#define mount fixture::move_mount
#define umount2 fixture::detach_mount
#define rmdir fixture::remove_directory
#include "../proc_mount.hpp"
#undef mkdtemp
#undef mkdir
#undef mount
#undef umount2
#undef rmdir

constexpr const char *root_mount = "20 1 0:19 / /proc rw - proc proc rw,gid=3009,hidepid=invisible\n";
const std::string children = std::string(root_mount) +
    "21 20 0:17 /memory /proc/meminfo rw - tmpfs tmpfs rw\n"
    "22 20 0:18 / /proc/sys/fs/binfmt_misc rw - binfmt_misc none rw\n";

/** Check each failed syscall and retain its original diagnostic across successful/failed rollback. */
void check_failure(int step, const char *stage, int error, bool rollback_fails = false) {
    using namespace fixture;
    calls.clear(); fail_at = step; injected_errno = error; reject_rollback = false;
    {
        nativeprofile::ProcMountSwap transaction;
        require(!transaction.begin("gid=3009,hidepid=invisible", children), "injected begin must fail");
        require(calls.size() == static_cast<size_t>(step), "stop syscalls at first error");
        require(transaction.failure_stage() == std::string(stage), "precise failed stage");
        require(transaction.failure_errno() == error && errno == error, "original syscall errno");
        reject_rollback = rollback_fails;
        errno = EDOM;
        require(transaction.rollback() != rollback_fails, "rollback result");
        require(transaction.failure_stage() == std::string(stage), "stage survives rollback");
        require(transaction.failure_errno() == error, "errno survives rollback");
        if (step == 8 && !rollback_fails) {
            require(calls.size() == 11 && calls[8].source == "/proc/meminfo" &&
                calls[9].operation == "umount2" && calls[9].target == "/proc" &&
                calls[10].target == "/proc", "restore moved child before original proc");
        }
        reject_rollback = false;
    }
    ++checks;
}

/** Reject incomplete or ambiguous captures before creating any transaction directory. */
void check_parse_failure(const std::string &text) {
    using namespace fixture;
    calls.clear(); fail_at = 0;
    nativeprofile::ProcMountSwap transaction;
    require(!transaction.begin("", text), "invalid mountinfo rejected");
    require(transaction.failure_stage() == std::string("parse_mountinfo") &&
        transaction.failure_errno() == EINVAL, "parser diagnostic uses explicit EINVAL");
    require(calls.empty(), "invalid mountinfo has no OS side effects");
    ++checks;
}

/** Validate success metadata, re-entry rejection, and existing commit/rollback behavior. */
void check_success(bool commit, bool reenter = false) {
    using namespace fixture;
    calls.clear(); fail_at = 0;
    {
        nativeprofile::ProcMountSwap transaction;
        require(transaction.begin("gid=3009", children), "begin success");
        require(transaction.failure_stage() == std::string("none") &&
            transaction.failure_errno() == 0, "success has no error");
        if (reenter) {
            const auto before = calls.size();
            require(!transaction.begin("", children), "active transaction cannot begin twice");
            require(transaction.failure_stage() == std::string("already_started") &&
                transaction.failure_errno() == EALREADY && calls.size() == before, "reentry diagnostic");
        }
        if (commit) require(transaction.commit(), "commit success");
        else require(transaction.rollback(), "rollback success");
    }
    require(calls.back().operation == "rmdir", "owned staging directory cleaned");
    ++checks;
}

/** Run bounded failure injection and optionally replay a captured table with the real parser. */
int main(int argc, char **argv) {
    check_failure(1, "create_staging_directory", EACCES);
    check_failure(2, "create_original_directory", ENOSPC);
    check_failure(3, "create_replacement_directory", EROFS);
    check_failure(4, "mount_replacement_proc", EPERM);
    check_failure(5, "move_original_proc", EBUSY);
    check_failure(6, "activate_replacement_proc", EINVAL);
    check_failure(7, "restore_proc_child", ENOENT);
    check_failure(8, "restore_proc_child", EIO);
    check_failure(8, "restore_proc_child", EIO, true);
    check_parse_failure("");
    check_parse_failure("20 1 0:19 / /proc rw - proc proc rw");
    check_parse_failure(std::string(root_mount) + root_mount);
    check_parse_failure(children + "23 20 0:21 / /proc/sys/fs rw - tmpfs tmpfs rw\n");
    check_success(false);
    check_success(true);
    check_success(false, true);
    if (argc == 2) {
        std::ifstream input(argv[1], std::ios::binary);
        fixture::require(static_cast<bool>(input), "capture readable");
        const std::string text{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
        const auto tree = nativeprofile::parse_proc_tree(text);
        fixture::require(tree.replaceable && tree.nested == std::vector<std::string>{"/meminfo"},
            "captured KSU-view topology accepted; does not attest worker view");
        std::cout << "capture_replay=pass bytes=" << text.size() << " nested=" << tree.nested.size() << '\n';
    } else if (argc != 1) return 2;
    std::cout << "proc_mount_failure_checks=" << fixture::checks << " passed\n";
}
