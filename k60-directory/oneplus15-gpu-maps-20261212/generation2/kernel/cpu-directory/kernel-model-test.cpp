/* SPDX-License-Identifier: GPL-2.0-only */
#include "model-protocol.h"
#include "cpu_sysfs_config.hpp"
#include "fixture-child.hpp"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <map>
#include <sched.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/fsuid.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <thread>
#include <unistd.h>
#include <vector>

static_assert(sizeof(na_cpu_model_record) == 40 && sizeof(na_cpu_model_query) == 32, "fixed record/query ABI");
static_assert(sizeof(na_cpu_model_read) == 48 && sizeof(na_cpu_model_list) == 40, "fixed read/list ABI");
static_assert(sizeof(na_cpu_model_entry) == 148 && sizeof(na_cpu_model_status) == 32, "fixed entry/status ABI");
static_assert(sizeof(na_cpu_model_attach_tree) == 16, "fixed normal-mount attachment ABI");

namespace {
unsigned checks = 0, failures = 0;
uid_t filesystem_uid = 65534;
gid_t filesystem_gid = 65534;
std::string filesystem_context;
std::string filesystem_mount_options = "context=u:object_r:system_file:s0";
struct Fd {
    int value;
    /** Own only this test's control descriptor; close it on every ordinary return. */
    explicit Fd(int descriptor) : value(descriptor) {}
    /** Drop this control's entire private kernel session before module unload. */
    ~Fd() { if (value >= 0) close(value); }
    Fd(const Fd &) = delete;
    Fd &operator=(const Fd &) = delete;
};
struct Expected { unsigned kind; std::string bytes; };

/** Preserve each failed contract and report exact syscall errno rather than treating unknown results as a pass. */
void check(bool condition, const std::string &name) {
    ++checks;
    if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s errno=%d\n", name.c_str(), errno); }
}

/** Encode a userspace address identically on ARM32 and ARM64. */
__u64 address(const void *pointer) { return static_cast<__u64>(reinterpret_cast<uintptr_t>(pointer)); }

/** Normalize real ioctl failure to a negative errno while retaining successful kernel returns. */
int call(int fd, unsigned long command, void *argument = nullptr) {
    errno = 0;
    const int result = ioctl(fd, command, argument);
    return result < 0 ? -errno : result;
}

/** Read a complete control status through the real native or compat ioctl handler. */
na_cpu_model_status state(int fd) {
    na_cpu_model_status result{};
    check(!call(fd, NA_CPU_MODEL_STATUS, &result) && result.version == NA_CPU_MODEL_VERSION, "status ABI");
    return result;
}

/** Query one bounded CPU-relative path without touching the application's real sysfs paths. */
int query(int fd, const std::string &path, na_cpu_model_query &output) {
    output = {}; output.version = NA_CPU_MODEL_VERSION;
    output.path_address = address(path.data()); output.path_length = path.size();
    return call(fd, NA_CPU_MODEL_QUERY, &output);
}

/** Stage exactly one public literal, denied record or absent record through the device's copy_from_user boundary. */
int add(int fd, const std::string &path, const Expected &value) {
    na_cpu_model_record record{}; record.version = NA_CPU_MODEL_VERSION; record.kind = value.kind;
    record.path_address = address(path.data()); record.path_length = path.size();
    if (value.kind == NA_CPU_MODEL_VALUE) { record.data_address = address(value.bytes.data()); record.length = value.bytes.size(); }
    return call(fd, NA_CPU_MODEL_ADD, &record);
}

/** Copy one literal range from the real kernel model; report errors separately from zero-byte success. */
int read_value(int fd, const std::string &path, int64_t offset, unsigned capacity, std::string &output) {
    std::vector<char> bytes(std::max(1U, capacity), '\x5a');
    na_cpu_model_read request{}; request.version = NA_CPU_MODEL_VERSION;
    request.path_address = address(path.data()); request.path_length = path.size();
    request.offset = offset; request.capacity = capacity; request.data_address = address(bytes.data());
    const int result = call(fd, NA_CPU_MODEL_READ, &request);
    output.clear();
    if (!result) {
        if (request.copied > capacity) return -EOVERFLOW;
        output.assign(bytes.data(), request.copied);
    }
    return result;
}

/** Derive expected configured parents and leaves directly from public records, with absent leaves excluded only from enumeration. */
std::map<std::string, Expected> expected_tree(const nlohmann::ordered_json &nodes) {
    std::map<std::string, Expected> result{{"", {1U, ""}}};
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const auto &path = it.key();
        if (!it->is_null())
            for (size_t at = path.find('/'); at != std::string::npos; at = path.find('/', at + 1))
                result[path.substr(0, at)] = {1U, ""};
        result[path] = {it->is_string() ? NA_CPU_MODEL_VALUE : it->is_null() ? NA_CPU_MODEL_ABSENT : NA_CPU_MODEL_DENIED,
                        it->is_string() ? it->get<std::string>() : ""};
    }
    return result;
}

/** Close all inherited root controls while retaining only this explicit read-only snapshot and standard streams. */
bool close_except_tree(int tree) {
    DIR *directory = opendir("/proc/self/fd");
    if (!directory) return false;
    const int own = dirfd(directory);
    for (;;) {
        errno = 0; const auto *entry = readdir(directory);
        if (!entry) { const int error = errno; closedir(directory); return !error; }
        char *end = nullptr; const long value = std::strtol(entry->d_name, &end, 10);
        if (end && !*end && value > 2 && value != own && value != tree) close(static_cast<int>(value));
    }
}

/** Consume actual kernel read/pread operations, including EOF and explicit zero-byte files. */
bool filesystem_bytes(int fd, std::string &output, bool positioned = false) {
    output.clear(); char buffer[17]; off_t offset = 0;
    for (;;) {
        const auto count = positioned ? pread(fd, buffer, sizeof(buffer), offset) : read(fd, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (!count) return true;
        output.append(buffer, static_cast<size_t>(count)); offset += count;
        if (output.size() > NA_CPU_MODEL_MAX_VALUE) { errno = EFBIG; return false; }
    }
}

/** Compare real directory entries and their stat identities; a readdir error must remain a test failure. */
void filesystem_directory(int root, const std::string &path, const std::map<std::string, Expected> &tree) {
    const int descriptor = openat(root, path.empty() ? "." : path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    check(descriptor >= 0, "VFS directory open:" + path);
    if (descriptor < 0) return;
    DIR *directory = fdopendir(descriptor);
    check(directory != nullptr, "VFS fdopendir:" + path);
    if (!directory) { close(descriptor); return; }
    std::vector<std::string> actual, expected;
    for (;;) {
        errno = 0; const auto *entry = readdir(directory);
        if (!entry) { check(!errno, "VFS directory reaches EOF:" + path); break; }
        const std::string name(entry->d_name);
        if (name == "." || name == "..") continue;
        struct stat info{};
        check(!fstatat(descriptor, name.c_str(), &info, AT_SYMLINK_NOFOLLOW) &&
              info.st_ino == entry->d_ino &&
              entry->d_type == (S_ISDIR(info.st_mode) ? DT_DIR : DT_REG), "VFS dirent metadata:" + path + "/" + name);
        actual.push_back(name);
    }
    for (const auto &[child, value] : tree) {
        if (child.empty() || value.kind == NA_CPU_MODEL_ABSENT) continue;
        const auto slash = child.rfind('/');
        if ((slash == std::string::npos ? std::string() : child.substr(0, slash)) == path)
            expected.push_back(slash == std::string::npos ? child : child.substr(slash + 1));
    }
    const auto first_order = actual;
    std::sort(actual.begin(), actual.end()); std::sort(expected.begin(), expected.end());
    check(actual == expected, "VFS exact configured directory children:" + path);
    rewinddir(directory); actual.clear();
    for (;;) {
        errno = 0; const auto *entry = readdir(directory);
        if (!entry) { check(!errno, "VFS rewound directory reaches EOF:" + path); break; }
        const std::string name(entry->d_name);
        if (name != "." && name != "..") actual.push_back(name);
    }
    check(actual == first_order, "VFS independent rewind and directory cursor:" + path);
    closedir(directory);
}

/** Exercise real VFS calls in an owned child, optionally copying a supplied ordinary-app identity without touching that application. */
int filesystem_child(int root, pid_t parent, const std::string &name, const nlohmann::ordered_json &nodes) {
    if (!nativeprofile::cpu_directory::fixture::bind_parent(parent) || unshare(CLONE_NEWNS) ||
        !close_except_tree(root)) return 30;
    if (setgroups(0, nullptr) || setresgid(filesystem_gid, filesystem_gid, filesystem_gid) ||
        setresuid(filesystem_uid, filesystem_uid, filesystem_uid) ||
        !nativeprofile::cpu_directory::fixture::bind_parent(parent)) return 30;
    if (!filesystem_context.empty()) {
        Fd context(open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC));
        if (context.value < 0 ||
            write(context.value, filesystem_context.data(), filesystem_context.size()) !=
                static_cast<ssize_t>(filesystem_context.size())) return 31;
        std::ifstream observed("/proc/self/attr/current"); std::string actual;
        std::getline(observed, actual, '\0');
        while (!actual.empty() && actual.back() == '\n') actual.pop_back();
        if (actual != filesystem_context) return 32;
    }
    checks = failures = 0;
    const auto tree = expected_tree(nodes);
    struct statfs filesystem{};
    check(!fstatfs(root, &filesystem) && static_cast<unsigned long>(filesystem.f_type) == 0x4e414350UL,
          "VFS exposes its own filesystem identity");
    std::set<ino_t> identities;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const std::string label = name + ":" + it.key();
        struct stat info{};
        errno = 0; const int metadata = fstatat(root, it.key().c_str(), &info, AT_SYMLINK_NOFOLLOW);
        if (it->is_null()) {
            check(metadata < 0 && errno == ENOENT, "VFS missing stat:" + label);
            errno = 0; Fd absent(openat(root, it.key().c_str(), O_RDONLY | O_CLOEXEC));
            check(absent.value < 0 && errno == ENOENT, "VFS missing open:" + label);
            continue;
        }
        check(!metadata && S_ISREG(info.st_mode) && info.st_ino && identities.insert(info.st_ino).second,
              "VFS distinct real inode:" + label);
        Fd path(openat(root, it.key().c_str(), O_PATH | O_CLOEXEC));
        check(path.value >= 0, "VFS O_PATH metadata:" + label);
        errno = 0; Fd opened(openat(root, it.key().c_str(), O_RDONLY | O_CLOEXEC));
        if (!it->is_string()) {
            check(opened.value < 0 && errno == EACCES, "VFS configured read denial:" + label);
            continue;
        }
        const auto wanted = it->get<std::string>(); std::string actual;
        check(opened.value >= 0 && filesystem_bytes(opened.value, actual) && actual == wanted,
              "VFS exact chunked read:" + label);
        check(opened.value >= 0 && filesystem_bytes(opened.value, actual, true) && actual == wanted,
              "VFS positioned reads:" + label);
        check(opened.value >= 0 && lseek(opened.value, 0, SEEK_SET) == 0 &&
              filesystem_bytes(opened.value, actual) && actual == wanted, "VFS seek and read:" + label);
        check(!metadata && static_cast<uint64_t>(info.st_size) == wanted.size(), "VFS literal size:" + label);
        errno = 0; Fd writer(openat(root, it.key().c_str(), O_WRONLY | O_CLOEXEC));
        check(writer.value < 0 && (errno == EROFS || errno == EACCES), "VFS readonly file:" + label);
    }
    for (const auto &[path, value] : tree)
        if (value.kind == 1U) filesystem_directory(root, path, tree);
    errno = 0; Fd delegated(openat(root, "uevent", O_RDONLY | O_CLOEXEC));
    check(delegated.value < 0 && errno == EOPNOTSUPP, "VFS unsupported source forwarding stays explicit");
    check(fchdir(root) == 0, "VFS snapshot can be a real working directory");
    for (auto it = nodes.begin(); it != nodes.end(); ++it) if (it->is_string()) {
        Fd from_cwd(open(it.key().c_str(), O_RDONLY | O_CLOEXEC)); std::string actual;
        check(from_cwd.value >= 0 && filesystem_bytes(from_cwd.value, actual) && actual == it->get<std::string>(),
              "VFS relative open from actual cwd");
        break;
    }
    std::printf("filesystem_profile=%s records=%zu checks=%u failures=%u abi_bits=%zu uid=%u context_copied=%s actual_art_process=false\n",
                name.c_str(), nodes.size(), checks, failures, sizeof(void *) * 8, getuid(),
                filesystem_context.empty() ? "false" : "true");
    std::fflush(stdout);
    return failures ? 1 : 0;
}

/** Obtain a real directory snapshot and retire its original control before testing its independent VFS lifetime. */
void filesystem_profile(const char *device, const std::string &name, const nlohmann::ordered_json &nodes) {
    Fd control(open(device, O_RDWR | O_CLOEXEC));
    check(control.value >= 0, "VFS independent control");
    if (control.value < 0) return;
    check(call(control.value, NA_CPU_MODEL_OPEN_TREE) == -ENODATA, "VFS requires a committed generation");
    check(!call(control.value, NA_CPU_MODEL_BEGIN), "VFS begin");
    for (auto it = nodes.begin(); it != nodes.end(); ++it)
        check(!add(control.value, it.key(), {it->is_string() ? NA_CPU_MODEL_VALUE :
            it->is_null() ? NA_CPU_MODEL_ABSENT : NA_CPU_MODEL_DENIED,
            it->is_string() ? it->get<std::string>() : ""}), "VFS stage:" + it.key());
    check(!call(control.value, NA_CPU_MODEL_COMMIT), "VFS commit");
    check(call(control.value, NA_CPU_MODEL_OPEN_TREE, reinterpret_cast<void *>(uintptr_t(1))) == -EINVAL,
          "VFS snapshot rejects unexpected arguments");
    {
        na_cpu_model_features features{};
        check(!call(control.value, NA_CPU_MODEL_FEATURES, &features) &&
              features.version == NA_CPU_MODEL_VERSION && !features.reserved[0] && !features.reserved[1],
              "VFS truthful platform capabilities");
        Fd internal(call(control.value, NA_CPU_MODEL_OPEN_TREE));
        check(features.flags & NA_CPU_MODEL_FEATURE_OPEN_TREE ? internal.value >= 0 :
              internal.value == -EOPNOTSUPP, "VFS internal snapshot matches reported platform support");
    }
    char folder[] = "/data/local/tmp/na-cpu-labeled-XXXXXX";
    char *created = mkdtemp(folder);
    check(created != nullptr, "VFS private mountpoint");
    if (!created) return;
    const int mounted = mount("na_cpu_directory", folder, "na_cpu_directory",
        MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, filesystem_mount_options.c_str());
    const int mount_error = errno;
    check(!mounted, "VFS normal mount with real context");
    if (mounted) {
        std::fprintf(stderr, "normal_mount_errno=%d\n", mount_error);
        rmdir(folder);
        return;
    }
    Fd root(open(folder, O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    check(root.value >= 0, "VFS normally mounted root descriptor");
    na_cpu_model_attach_tree attach{NA_CPU_MODEL_VERSION, root.value, {0, 0}};
    check(root.value >= 0 && !call(control.value, NA_CPU_MODEL_ATTACH_TREE, &attach), "VFS attach whole committed image");
    check(root.value >= 0 && call(control.value, NA_CPU_MODEL_ATTACH_TREE, &attach) == -EBUSY,
          "VFS cannot replace an attached live tree");
    char label[128]{};
    const auto label_size = root.value >= 0 ? fgetxattr(root.value, "security.selinux", label, sizeof(label)) : -1;
    check(label_size > 0 && std::string(label, strnlen(label, sizeof(label))) == "u:object_r:system_file:s0",
          "VFS actual mount label readback");
    check(!umount2(folder, MNT_DETACH), "VFS detach only owned mountpoint");
    check(!rmdir(folder), "VFS reclaim private mountpoint");
    if (root.value < 0) return;
    const int descriptor_flags = fcntl(root.value, F_GETFD);
    check(descriptor_flags >= 0 && (descriptor_flags & FD_CLOEXEC), "VFS snapshot descriptor is CLOEXEC");
    close(control.value); control.value = -1;
    std::fflush(stdout);
    const pid_t parent = getpid(), spawned = fork();
    check(spawned >= 0, "VFS owned reader fork");
    if (spawned < 0) return;
    if (!spawned) _exit(filesystem_child(root.value, parent, name, nodes));
    nativeprofile::cpu_directory::fixture::Child owned(spawned);
    const auto observed = owned.wait(15000);
    check(observed.reaped && !observed.error && !observed.timed_out &&
          WIFEXITED(observed.status) && !WEXITSTATUS(observed.status), "VFS reader outlives retired control");
}

/** Compare complete immediate-child lists and require undersized output to fail without copying a partial entry. */
void directory(int fd, const std::string &path, const std::map<std::string, Expected> &tree) {
    std::vector<std::string> expected;
    for (const auto &[child, value] : tree) {
        if (child.empty() || value.kind == NA_CPU_MODEL_ABSENT) continue;
        const auto at = child.rfind('/');
        if ((at == std::string::npos ? std::string() : child.substr(0, at)) == path) expected.push_back(child);
    }
    na_cpu_model_list list{}; list.version = NA_CPU_MODEL_VERSION;
    list.path_address = address(path.data()); list.path_length = path.size();
    check(!call(fd, NA_CPU_MODEL_LIST, &list) && list.needed == expected.size(), "list size:" + path);
    if (expected.size() > 1) {
        na_cpu_model_entry untouched; std::memset(&untouched, 0x5a, sizeof(untouched));
        const auto before = untouched; list.capacity = 1; list.entries_address = address(&untouched);
        check(call(fd, NA_CPU_MODEL_LIST, &list) == -ENOSPC && list.needed == expected.size() &&
              !std::memcmp(&untouched, &before, sizeof(before)), "list insufficient buffer stays untouched:" + path);
    }
    std::vector<na_cpu_model_entry> entries(expected.size());
    list.capacity = entries.size(); list.entries_address = address(entries.data());
    check(!call(fd, NA_CPU_MODEL_LIST, &list) && list.needed == expected.size(), "list complete:" + path);
    for (size_t index = 0; index < entries.size(); ++index) {
        const auto &entry = entries[index];
        const bool terminated = std::memchr(entry.path, 0, sizeof(entry.path));
        check(terminated && expected[index] == entry.path && entry.identity > 0 && !entry.reserved &&
              entry.kind == tree.at(expected[index]).kind && entry.length == tree.at(expected[index]).bytes.size(),
              "list exact child:" + expected[index]);
    }
}

/** Commit every public profile and compare all configured bytes, errors, model identities and immediate directory entries. */
void profile(int fd, int independent, const std::string &name, const nlohmann::ordered_json &nodes) {
    const unsigned failures_before = failures;
    check(nativeprofile::valid_cpu_sysfs(nodes), name + " input grammar");
    const auto before = state(fd);
    check(!call(fd, NA_CPU_MODEL_BEGIN), name + " begin");
    const auto expected = expected_tree(nodes);
    for (auto it = nodes.begin(); it != nodes.end(); ++it)
        check(!add(fd, it.key(), expected.at(it.key())), name + ":stage:" + it.key());
    auto staged = state(fd);
    check(staged.staging && staged.staged_records == nodes.size() && staged.generation == before.generation &&
          staged.active_records == before.active_records, name + " unpublished staging");
    check(!call(fd, NA_CPU_MODEL_COMMIT), name + " commit");
    auto committed = state(fd);
    check(committed.generation == before.generation + 1 && committed.active_records == nodes.size() &&
          !committed.staging && !committed.staged_records && !committed.staged_bytes, name + " complete generation");
    std::set<unsigned> identities;
    for (const auto &[path, value] : expected) {
        na_cpu_model_query observed{};
        const int query_result = query(fd, path, observed);
        const bool identity_matches = value.kind == NA_CPU_MODEL_ABSENT ? observed.identity == 0 :
            observed.identity > 0 && identities.insert(observed.identity).second;
        check(!query_result && observed.kind == value.kind && observed.length == value.bytes.size() &&
              identity_matches, name + ":query:" + path);
        if (query_result || observed.kind != value.kind || observed.length != value.bytes.size() || !identity_matches)
            std::fprintf(stderr, "query_result=%d kind=%u identity=%u length=%u expected_kind=%u\n",
                         query_result, observed.kind, observed.identity, observed.length, value.kind);
        std::string bytes;
        const int result = read_value(fd, path, 0, NA_CPU_MODEL_MAX_VALUE, bytes);
        if (value.kind == NA_CPU_MODEL_VALUE) {
            check(!result && bytes == value.bytes, name + ":literal:" + path);
            check(!read_value(fd, path, 0, 1, bytes) && bytes == value.bytes.substr(0, 1), name + ":short:" + path);
            check(!read_value(fd, path, value.bytes.size(), 8, bytes) && bytes.empty(), name + ":eof:" + path);
            check(!read_value(fd, path, 1, 7, bytes) && bytes == (value.bytes.empty() ? "" : value.bytes.substr(1, 7)),
                  name + ":offset:" + path);
        } else {
            const int wanted = value.kind == 1U ? -EISDIR : value.kind == NA_CPU_MODEL_DENIED ? -EACCES : -ENOENT;
            check(result == wanted, name + ":exact-error:" + path);
        }
        if (value.kind == 1U) directory(fd, path, expected);
    }
    na_cpu_model_query source{}; std::string bytes;
    check(!query(fd, "uevent", source) && source.kind == 0 &&
          read_value(fd, "uevent", 0, 8, bytes) == -EOPNOTSUPP, name + " original source stays explicit");
    check(read_value(fd, "online", -1, 8, bytes) == -EINVAL, name + " negative offset");
    check(state(independent).generation == 0, name + " other descriptor unchanged");
    std::printf("profile=%s records=%zu real_kernel_ioctl=%s\n", name.c_str(), nodes.size(),
                failures == failures_before ? "passed" : "failed");
}

/** Poison only pending input and prove duplicate records, user-copy faults and invalid paths preserve the last good model. */
void errors(int fd) {
    const auto before = state(fd); std::string original, bytes;
    check(!read_value(fd, "online", 0, 8192, original), "rollback baseline read");
    check(!call(fd, NA_CPU_MODEL_BEGIN) && !add(fd, "online", {NA_CPU_MODEL_VALUE, "replacement\n"}), "duplicate staging");
    check(add(fd, "online", {NA_CPU_MODEL_VALUE, "duplicate\n"}) == -EEXIST &&
          call(fd, NA_CPU_MODEL_COMMIT) == -EEXIST, "duplicate poisons whole transaction");
    check(!read_value(fd, "online", 0, 8192, bytes) && bytes == original && state(fd).generation == before.generation,
          "duplicate retains previous bytes and generation");
    check(!call(fd, NA_CPU_MODEL_BEGIN), "copy-fault begin");
    na_cpu_model_record fault{}; fault.version = NA_CPU_MODEL_VERSION; fault.kind = NA_CPU_MODEL_VALUE;
    fault.path_address = 1; fault.path_length = 6;
    check(call(fd, NA_CPU_MODEL_ADD, &fault) == -EFAULT && call(fd, NA_CPU_MODEL_COMMIT) == -EFAULT,
          "bad user pointer poisons complete staging");
    check(!call(fd, NA_CPU_MODEL_ABORT) && !read_value(fd, "online", 0, 8192, bytes) && bytes == original,
          "abort retains committed bytes");
    check(!call(fd, NA_CPU_MODEL_BEGIN) && call(fd, NA_CPU_MODEL_COMMIT) == -EINVAL, "empty commit rejected");
    check(!call(fd, NA_CPU_MODEL_ABORT), "empty staging aborted");
    na_cpu_model_query invalid{};
    check(query(fd, "../online", invalid) == -EINVAL, "path traversal rejected");
    check(query(fd, std::string(129, 'a'), invalid) == -ENAMETOOLONG, "oversized path rejected");
    invalid.version = NA_CPU_MODEL_VERSION + 1;
    check(call(fd, NA_CPU_MODEL_QUERY, &invalid) == -EINVAL, "unsupported version rejected");
    check(call(fd, NA_CPU_MODEL_STATUS, reinterpret_cast<void *>(uintptr_t(1))) == -EFAULT, "bad reply address rejected");
    check(call(fd, _IO(0xbd, 0x7f)) == -ENOTTY, "unknown ioctl rejected");
}

/** Lower only a newly forked test child's own credentials and prove transferred controls recheck current privilege. */
void permissions(int fd, const char *device) {
    for (bool fsuid_only : {false, true}) {
        const pid_t parent = getpid(), child = fork();
        check(child >= 0, "permission fixture fork");
        if (child < 0) continue;
        if (!child) {
            if (!nativeprofile::cpu_directory::fixture::bind_parent(parent)) _exit(10);
            if (fsuid_only) {
                (void)setfsuid(65534);
                if (setfsuid(static_cast<uid_t>(-1)) != 65534) _exit(11);
            } else if (setgroups(0, nullptr) || setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(12);
            const unsigned long commands[] = {NA_CPU_MODEL_BEGIN, NA_CPU_MODEL_ADD, NA_CPU_MODEL_COMMIT, NA_CPU_MODEL_ABORT,
                    NA_CPU_MODEL_CLEAR, NA_CPU_MODEL_QUERY, NA_CPU_MODEL_READ, NA_CPU_MODEL_LIST, NA_CPU_MODEL_STATUS,
                    NA_CPU_MODEL_OPEN_TREE, NA_CPU_MODEL_ATTACH_TREE};
            for (unsigned long command : commands)
                if (call(fd, command) != -EPERM) _exit(13);
            const int other = open(device, O_RDWR | O_CLOEXEC);
            if (other >= 0) { close(other); _exit(14); }
            if (errno != EACCES && errno != EPERM) _exit(15);
            _exit(0);
        }
        nativeprofile::cpu_directory::fixture::Child owned(child);
        const auto result = owned.wait(3000);
        check(result.reaped && !result.timed_out && !result.error && WIFEXITED(result.status) && !WEXITSTATUS(result.status),
              fsuid_only ? "root with changed fsuid denied on all operations" : "non-root transferred control denied on all operations");
        if (result.reaped && WIFEXITED(result.status) && WEXITSTATUS(result.status))
            std::fprintf(stderr, "permission fixture exit=%d fsuid_only=%d\n", WEXITSTATUS(result.status), fsuid_only);
    }
}

/** Serialize actual reads and whole-model replacements concurrently, requiring every returned literal to belong to one complete generation. */
void concurrent(int fd) {
    const Expected first{NA_CPU_MODEL_VALUE, "first\n"}, second{NA_CPU_MODEL_VALUE, "second\n"};
    check(!call(fd, NA_CPU_MODEL_BEGIN) && !add(fd, "online", first) && !call(fd, NA_CPU_MODEL_COMMIT), "concurrent baseline");
    std::atomic<unsigned> bad{0}, reads{0};
    std::vector<std::thread> readers;
    for (unsigned thread = 0; thread < 4; ++thread) readers.emplace_back([&] {
        for (unsigned index = 0; index < 128; ++index) {
            std::string bytes;
            if (read_value(fd, "online", 0, 32, bytes) || (bytes != first.bytes && bytes != second.bytes)) ++bad;
            ++reads;
        }
    });
    for (unsigned index = 0; index < 32; ++index)
        check(!call(fd, NA_CPU_MODEL_BEGIN) && !add(fd, "online", index % 2 ? first : second) &&
              !call(fd, NA_CPU_MODEL_COMMIT), "concurrent complete commit");
    for (auto &thread : readers) thread.join();
    check(reads == 512 && bad == 0, "512 concurrent reads retain exact complete literals");
    std::printf("concurrent_reads=%u invalid_reads=%u\n", reads.load(), bad.load());
}

/** Capture mount tables only for an exact before/after equality check; never rewrite their contents. */
std::string mounts() { std::ifstream stream("/proc/self/mountinfo"); std::ostringstream result; result << stream.rdbuf(); return result.str(); }
}

/** Exercise explicit CPU-tree FDs with compatible file/filesystem labels; "none" and "sysfs" retain the failing label controls. */
int main(int argc, char **argv) {
    if (argc != 3 && argc != 6) return 2;
    const char *filesystem_label = std::getenv("NA_CPU_TREE_FSCONTEXT");
    const std::string label = filesystem_label && *filesystem_label ? filesystem_label : "tmpfs";
    if (label != "none") {
        if (label != "sysfs" && label != "tmpfs") return 12;
        filesystem_mount_options += ",fscontext=u:object_r:" + label + ":s0";
    }
    std::printf("filesystem_mount_options=%s\n", filesystem_mount_options.c_str());
    if (argc == 6) {
        char *end = nullptr; errno = 0; const auto uid = std::strtoul(argv[3], &end, 10);
        if (errno || !end || *end || uid < 10000 || uid > 199999) return 8;
        filesystem_uid = static_cast<uid_t>(uid);
        errno = 0; const auto gid = std::strtoul(argv[4], &end, 10);
        if (errno || !end || *end || gid != uid) return 9;
        filesystem_gid = static_cast<gid_t>(gid);
        filesystem_context = argv[5];
        if (filesystem_context.rfind("u:r:untrusted_app", 0) != 0 ||
            filesystem_context.size() > 255 || filesystem_context.find('\n') != std::string::npos) return 10;
    }
    nlohmann::ordered_json fixtures;
    try { std::ifstream input(argv[2]); input >> fixtures; } catch (...) { return 3; }
    if (!fixtures.is_object() || fixtures.empty()) return 4;
    if (unshare(CLONE_NEWNS) || mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return 11;
    const auto before_mounts = mounts();
    const int seccomp_before = prctl(PR_GET_SECCOMP), nnp_before = prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
    Fd control(open(argv[1], O_RDWR | O_CLOEXEC)), independent(open(argv[1], O_RDWR | O_CLOEXEC));
    if (control.value < 0 || independent.value < 0) { std::fprintf(stderr, "model open failed errno=%d\n", errno); return 5; }
    check(state(control.value).generation == 0 && state(independent.value).generation == 0, "fresh independent sessions");
    na_cpu_model_query empty{};
    check(query(control.value, "online", empty) == -ENODATA, "fresh control has no published model");
    for (auto it = fixtures.begin(); it != fixtures.end(); ++it) {
        profile(control.value, independent.value, it.key(), it.value());
        filesystem_profile(argv[1], it.key(), it.value());
    }
    filesystem_profile(argv[1], "empty-and-denied-boundary", nlohmann::ordered_json{
        {"online", ""}, {"cpu0/online", false}, {"cpu0/topology/core_id", "0\n"},
        {"cpu0/topology/cluster_id", nullptr}, {"cpu0/cpufreq/scaling_cur_freq", "111\n"},
        {"cpu1/cpufreq/scaling_cur_freq", "222\n"}});
    errors(control.value);
    permissions(control.value, argv[1]);
    concurrent(control.value);
    const auto before_clear = state(control.value);
    check(!call(control.value, NA_CPU_MODEL_CLEAR) && state(control.value).generation == before_clear.generation &&
          query(control.value, "online", empty) == -ENODATA, "clear retires data without reusing generation");
    for (unsigned index = 0; index < 16; ++index) {
        Fd fresh(open(argv[1], O_RDWR | O_CLOEXEC));
        check(fresh.value >= 0, "fresh close/reopen cycle");
        if (fresh.value >= 0) check(state(fresh.value).generation == 0, "reopened control is empty");
    }
    check(!before_mounts.empty() && mounts() == before_mounts, "mountinfo unchanged");
    check(seccomp_before >= 0 && prctl(PR_GET_SECCOMP) == seccomp_before && nnp_before >= 0 &&
          prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == nnp_before, "seccomp and no_new_privs unchanged");
    std::printf("checks=%u failures=%u scope=real-kernel-model-ioctl abi_bits=%zu seccomp_used=false kernel_sysfs_routing=false\n",
                checks, failures, sizeof(void *) * 8);
    return failures ? 1 : 0;
}
