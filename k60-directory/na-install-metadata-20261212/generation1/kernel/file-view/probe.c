/* SPDX-License-Identifier: GPL-2.0-only */
/* Freestanding arm64 test: no Android runtime or Zygisk dependency. */
#include "na_file_view_protocol.h"

typedef unsigned long usize;
typedef long isize;

struct file_stat {
    unsigned long dev, ino;
    unsigned int mode, nlink, uid, gid;
    unsigned long rdev, pad1;
    long size;
    int blksize, pad2;
    long blocks, atime;
    unsigned long atime_ns;
    long mtime;
    unsigned long mtime_ns;
    long ctime;
    unsigned long ctime_ns;
    unsigned int unused[2];
};
struct file_system {
    long type, bsize;
    unsigned long blocks, bfree, bavail, files, ffree;
    int fsid[2];
    long namelen, frsize, flags, spare[4];
};
struct sample {
    struct file_stat metadata;
    struct file_system filesystem;
    long count, map_error, mount_lines;
    char bytes[16], mapped[16], path[96];
    unsigned int uid, gid, groups[64];
    long group_count, label_count;
    char context[160], label[160];
};
struct child { long pid, command, reply; };
static int checks, failures;
static const char *fixture = "/dev/na_file_view_fixture";
static const char *control_device = "/dev/na_file_view";
static unsigned int test_uid = 12345, test_gid = 12345, test_groups[64];
static unsigned int test_group_count;
static char test_context[160];
static const char original[] = "origin-data\n";
static const char replacement[] = "target-data\n";
static const char second[] = "second-data\n";

/** Issue the actual arm64 syscall, retaining negative errno values for assertions. */
static long call(long number, long a, long b, long c, long d, long e, long f)
{
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b, x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d, x4 __asm__("x4") = e, x5 __asm__("x5") = f;
    register long x8 __asm__("x8") = number;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8) : "memory", "cc");
    return x0;
}

/** Supply only compiler-emitted memory primitives, without importing a libc. */
void *memset(void *target, int byte, usize size)
{
    unsigned char *out = target;
    for (usize i = 0; i < size; ++i) out[i] = byte;
    return target;
}

/** Copy complete syscall messages without a libc dependency. */
void *memcpy(void *target, const void *source, usize size)
{
    unsigned char *out = target; const unsigned char *in = source;
    for (usize i = 0; i < size; ++i) out[i] = in[i];
    return target;
}

/** Compare literal expectations independently from the driver's implementation. */
static int same(const void *left, const void *right, usize size)
{
    const unsigned char *a = left, *b = right;
    for (usize i = 0; i < size; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

/** Emit bounded ASCII diagnostics through a direct write syscall. */
static void text(const char *value)
{
    usize length = 0; while (value[length]) ++length;
    call(64, 1, (long)value, length, 0, 0, 0);
}

/** Read a short procfs field and retain an explicit terminator for parsing. */
static long read_text(const char *path, char *bytes, usize capacity)
{
    long fd = call(56, -100, (long)path, 0x80000, 0, 0, 0);
    if (fd < 0) return fd;
    long size = call(63, fd, (long)bytes, capacity - 1, 0, 0, 0);
    call(57, fd, 0, 0, 0, 0, 0);
    if (size >= 0) bytes[size] = 0;
    return size;
}

/** Parse one independent decimal identity value, advancing only over decimal digits. */
static unsigned long decimal(const char **cursor)
{
    unsigned long value = 0;
    while (**cursor >= '0' && **cursor <= '9') value = value * 10 + *(*cursor)++ - '0';
    return value;
}

/** Format procfs paths for the identity loader declared before its implementation. */
static void proc_path(char *out, long number, const char *suffix);

/** Copy the real application's complete Unix identity and SELinux domain for a disposable reader. */
static int identity_from(long pid)
{
    char path[80], bytes[8192] = {0}; proc_path(path, pid, "/status");
    if (read_text(path, bytes, sizeof(bytes)) <= 0) return 0;
    int found = 0;
    for (const char *line = bytes; *line;) {
        const char *value = 0;
        if (same(line, "Uid:", 4)) { value = line + 4; while (*value == '\t' || *value == ' ') ++value; test_uid = decimal(&value); found |= 1; }
        if (same(line, "Gid:", 4)) { value = line + 4; while (*value == '\t' || *value == ' ') ++value; test_gid = decimal(&value); found |= 2; }
        if (same(line, "Groups:", 7)) {
            value = line + 7; test_group_count = 0;
            while (*value == '\t' || *value == ' ') ++value;
            while (*value >= '0' && *value <= '9' && test_group_count < 64) {
                test_groups[test_group_count++] = decimal(&value);
                while (*value == '\t' || *value == ' ') ++value;
            }
            if (*value != '\n' && *value) return 0;
            found |= 4;
        }
        while (*line && *line != '\n') ++line;
        if (*line) ++line;
    }
    proc_path(path, pid, "/attr/current");
    if (read_text(path, test_context, sizeof(test_context)) <= 0) return 0;
    for (usize i = 0; test_context[i]; ++i) if (test_context[i] == '\n') test_context[i] = 0;
    return found == 7 && test_uid >= 10000 && test_context[0];
}

/** Record one observable outcome, including missing setup as a failure. */
static void check(int okay, const char *name)
{
    ++checks; failures += !okay;
    text(okay ? "PASS " : "FAIL "); text(name); text("\n");
}

/** Open one original path with no userspace interception layer. */
static long open_read(const char *path)
{
    return call(56, -100, (long)path, 0x80000, 0, 0, 0);
}

/** Append one decimal PID or descriptor to a procfs path. */
static void proc_path(char *out, long number, const char *suffix)
{
    const char prefix[] = "/proc/"; char reverse[24]; usize at = 0, length = 0;
    for (usize i = 0; prefix[i]; ++i) out[at++] = prefix[i];
    do { reverse[length++] = '0' + number % 10; number /= 10; } while (number);
    while (length) out[at++] = reverse[--length];
    for (usize i = 0; suffix[i]; ++i) out[at++] = suffix[i];
    out[at] = 0;
}

/** Read the real task creation tick from procfs, not from a driver response. */
static unsigned long start_ticks(long pid)
{
    char path[80], bytes[4096] = {0}; proc_path(path, pid, "/stat");
    long fd = open_read(path), size = fd < 0 ? -1 : call(63, fd, (long)bytes, sizeof(bytes) - 1, 0, 0, 0);
    if (fd >= 0) call(57, fd, 0, 0, 0, 0, 0);
    if (size <= 0) return 0;
    long at = size - 1; while (at >= 0 && bytes[at] != ')') --at;
    if (at < 0) return 0;
    ++at;
    for (int field = 3; field <= 22; ++field) {
        while (bytes[at] == ' ') ++at;
        if (field == 22) {
            unsigned long value = 0;
            while (bytes[at] >= '0' && bytes[at] <= '9') value = value * 10 + bytes[at++] - '0';
            return value;
        }
        while (bytes[at] && bytes[at] != ' ') ++at;
    }
    return 0;
}

/** Count the child's own mountinfo records before and after a view is activated. */
static long mount_lines(void)
{
    char bytes[4096]; long count = 0, size, fd = open_read("/proc/self/mountinfo");
    if (fd < 0) return fd;
    while ((size = call(63, fd, (long)bytes, sizeof(bytes), 0, 0, 0)) > 0)
        for (long i = 0; i < size; ++i) count += bytes[i] == '\n';
    call(57, fd, 0, 0, 0, 0, 0);
    return size < 0 ? size : count;
}

/** Observe bytes, mmap, inode/filesystem metadata and the original descriptor path. */
static void observe_fd(long fd, struct sample *result)
{
    memset(result, 0, sizeof(*result));
    result->mount_lines = mount_lines();
    result->uid = call(174, 0, 0, 0, 0, 0, 0);
    result->gid = call(176, 0, 0, 0, 0, 0, 0);
    result->group_count = call(158, 64, (long)result->groups, 0, 0, 0, 0);
    read_text("/proc/self/attr/current", result->context, sizeof(result->context));
    if (fd < 0) { result->count = fd; return; }
    call(62, fd, 0, 0, 0, 0, 0);
    result->count = call(63, fd, (long)result->bytes, sizeof(result->bytes), 0, 0, 0);
    call(80, fd, (long)&result->metadata, 0, 0, 0, 0);
    call(44, fd, (long)&result->filesystem, 0, 0, 0, 0);
    result->label_count = call(10, fd, (long)"security.selinux", (long)result->label, sizeof(result->label) - 1, 0, 0);
    long memory = call(222, 0, 4096, 1, 2, fd, 0);
    result->map_error = memory < 0 ? memory : 0;
    if (memory > 0) {
        memcpy(result->mapped, (const void *)memory, 12);
        call(215, memory, 4096, 0, 0, 0, 0);
    }
    char link[80]; proc_path(link, fd, "");
    /* /proc/self/fd/N is independent from the parent's namespace and identity. */
    const char prefix[] = "/proc/self/fd/"; usize at = 0, n = 0; char reverse[24]; long value = fd;
    for (usize i = 0; prefix[i]; ++i) link[at++] = prefix[i];
    do { reverse[n++] = '0' + value % 10; value /= 10; } while (value);
    while (n) link[at++] = reverse[--n]; link[at] = 0;
    call(78, -100, (long)link, (long)result->path, sizeof(result->path) - 1, 0, 0);
}

/** Start a disposable UID in a fresh unchanged mount namespace. */
static struct child spawn(int isolated, unsigned int uid)
{
    int commands[2], replies[2]; struct child result = {-1, -1, -1};
    if (call(59, (long)commands, 0, 0, 0, 0, 0) || call(59, (long)replies, 0, 0, 0, 0, 0)) return result;
    long pid = call(220, 17, 0, 0, 0, 0, 0);
    if (!pid) {
        call(57, commands[1], 0, 0, 0, 0, 0); call(57, replies[0], 0, 0, 0, 0, 0);
        for (long fd = 3; fd < 256; ++fd)
            if (fd != commands[0] && fd != replies[1]) call(57, fd, 0, 0, 0, 0, 0);
        long ready = (!isolated || !call(97, 0x20000, 0, 0, 0, 0, 0)) &&
            !call(159, test_group_count, (long)test_groups, 0, 0, 0, 0) &&
            !call(149, test_gid, test_gid, test_gid, 0, 0, 0) && !call(147, uid, uid, uid, 0, 0, 0);
        if (ready && test_context[0]) {
            long attribute = call(56, -100, (long)"/proc/self/attr/current", 1 | 0x80000, 0, 0, 0);
            usize length = 0; while (test_context[length]) ++length;
            ready = attribute >= 0 && call(64, attribute, (long)test_context, length, 0, 0, 0) == (long)length;
            if (attribute >= 0) call(57, attribute, 0, 0, 0, 0, 0);
        }
        call(64, replies[1], (long)&ready, sizeof(ready), 0, 0, 0);
        char command; long held = -1, mapped = -1;
        while (ready && call(63, commands[0], (long)&command, 1, 0, 0, 0) == 1 && command != 'q') {
            struct sample observation = {0};
            if (command == 'h') {
                held = open_read(fixture);
                mapped = held < 0 ? held : call(222, 0, 4096, 1, 2, held, 0);
                observation.count = held;
                observation.map_error = mapped < 0 ? mapped : 0;
            } else if (command == 'k') {
                observe_fd(held, &observation);
                if (mapped > 0) memcpy(observation.mapped, (void *)mapped, 12);
            } else {
                long fd = open_read(fixture); observe_fd(fd, &observation);
                if (fd >= 0) call(57, fd, 0, 0, 0, 0, 0);
            }
            if (call(64, replies[1], (long)&observation, sizeof(observation), 0, 0, 0) != sizeof(observation)) break;
        }
        if (held >= 0) call(57, held, 0, 0, 0, 0, 0);
        if (mapped > 0) call(215, mapped, 4096, 0, 0, 0, 0);
        call(94, 0, 0, 0, 0, 0, 0); __builtin_unreachable();
    }
    call(57, commands[0], 0, 0, 0, 0, 0); call(57, replies[1], 0, 0, 0, 0, 0);
    long ready = 0;
    if (pid > 0 && call(63, replies[0], (long)&ready, sizeof(ready), 0, 0, 0) == sizeof(ready) && ready)
        result = (struct child){pid, commands[1], replies[0]};
    return result;
}

/** Request a real read from the already dropped UID, rejecting short replies. */
static int command_child(struct child child, char command, struct sample *sample)
{
    return child.pid > 0 && call(64, child.command, (long)&command, 1, 0, 0, 0) == 1 &&
        call(63, child.reply, (long)sample, sizeof(*sample), 0, 0, 0) == sizeof(*sample);
}

/** Request a fresh open rather than reusing a pre-commit descriptor. */
static int sample_child(struct child child, struct sample *sample)
{
    return command_child(child, 'r', sample);
}

/** Create another disposable identity in an existing test namespace, restoring the controller first. */
static struct child spawn_peer(long pid, unsigned int uid)
{
    char path[80]; proc_path(path, pid, "/ns/mnt");
    long original_namespace = open_read("/proc/self/ns/mnt"), target_namespace = open_read(path);
    struct child result = {-1, -1, -1};
    if (original_namespace >= 0 && target_namespace >= 0 && !call(268, target_namespace, 0x20000, 0, 0, 0, 0))
        result = spawn(0, uid);
    check(original_namespace >= 0 && !call(268, original_namespace, 0x20000, 0, 0, 0, 0), "restore_controller_namespace");
    if (original_namespace >= 0) call(57, original_namespace, 0, 0, 0, 0, 0);
    if (target_namespace >= 0) call(57, target_namespace, 0, 0, 0, 0, 0);
    return result;
}

/** Check the actual ioctl on a root-opened descriptor after dropping the child credentials. */
static int rejects_transferred_control(long control)
{
    int replies[2]; long answer = 0;
    if (call(59, (long)replies, 0, 0, 0, 0, 0)) return 0;
    long pid = call(220, 17, 0, 0, 0, 0, 0);
    if (!pid) {
        struct na_file_view_status status = {0};
        call(57, replies[0], 0, 0, 0, 0, 0);
        if (!call(149, 12345, 12345, 12345, 0, 0, 0) && !call(147, 12345, 12345, 12345, 0, 0, 0))
            answer = call(29, control, NA_FILE_VIEW_STATUS, (long)&status, 0, 0, 0);
        call(64, replies[1], (long)&answer, sizeof(answer), 0, 0, 0);
        call(94, 0, 0, 0, 0, 0, 0); __builtin_unreachable();
    }
    call(57, replies[1], 0, 0, 0, 0, 0);
    long count = call(63, replies[0], (long)&answer, sizeof(answer), 0, 0, 0);
    call(57, replies[0], 0, 0, 0, 0, 0); call(260, pid, 0, 0, 0, 0, 0);
    return count == sizeof(answer) && answer == -1;
}

/** Release only this test's own child and pipe descriptors. */
static void finish(struct child child)
{
    if (child.pid <= 0) return;
    const char quit = 'q'; call(64, child.command, (long)&quit, 1, 0, 0, 0);
    call(57, child.command, 0, 0, 0, 0, 0); call(57, child.reply, 0, 0, 0, 0, 0);
    call(260, child.pid, 0, 0, 0, 0, 0);
}

/** Publish one independently bound target through the public fixed-width protocol. */
static long publish(struct child child, long source, const char *bytes, usize length)
{
    char path[80]; struct file_stat namespace_stat = {0};
    proc_path(path, child.pid, "/ns/mnt");
    long space = open_read(path), control = open_read(control_device);
    long shadow = call(279, (long)"na-test-view", 1, 0, 0, 0, 0);
    if (space < 0 || control < 0 || shadow < 0) return -1;
    call(64, shadow, (long)bytes, length, 0, 0, 0); call(80, space, (long)&namespace_stat, 0, 0, 0, 0);
    struct na_file_view_target target = {NA_FILE_VIEW_VERSION, child.pid, test_uid, space,
        start_ticks(child.pid), namespace_stat.ino, {0, 0}};
    struct na_file_view_rule rule = {NA_FILE_VIEW_VERSION, source, shadow, 0};
    struct na_file_view_target invalid = target; ++invalid.start_ticks;
    check(call(29, control, NA_FILE_VIEW_BIND, (long)&invalid, 0, 0, 0) == -116, "reject_stale_start_tick");
    invalid = target; ++invalid.uid;
    check(call(29, control, NA_FILE_VIEW_BIND, (long)&invalid, 0, 0, 0) == -116, "reject_wrong_uid");
    long bound = call(29, control, NA_FILE_VIEW_BIND, (long)&target, 0, 0, 0);
    check(!bound && call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0) == -22, "reject_empty_commit");
    long path_only = call(56, -100, (long)fixture, 0x200000 | 0x80000, 0, 0, 0);
    struct na_file_view_rule invalid_rule = {NA_FILE_VIEW_VERSION, path_only, shadow, 0};
    check(path_only >= 0 && call(29, control, NA_FILE_VIEW_ADD, (long)&invalid_rule, 0, 0, 0) == -9,
          "reject_path_only_source_descriptor");
    if (path_only >= 0) call(57, path_only, 0, 0, 0, 0, 0);
    long proc_source = open_read("/proc/cpuinfo");
    invalid_rule.original_fd = proc_source;
    check(proc_source >= 0 && call(29, control, NA_FILE_VIEW_ADD, (long)&invalid_rule, 0, 0, 0) == -22,
          "reject_procfs_source_preserve_cpu_path");
    if (proc_source >= 0) call(57, proc_source, 0, 0, 0, 0, 0);
    long added = bound ? bound : call(29, control, NA_FILE_VIEW_ADD, (long)&rule, 0, 0, 0);
    check(!added && call(29, control, NA_FILE_VIEW_ADD, (long)&rule, 0, 0, 0) == -17, "reject_duplicate_inode");
    long committed = added ? added : call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0);
    check(!bound, "bind_exact_live_target"); check(!added, "add_source_and_shadow_fds"); check(!committed, "commit_complete_view");
    call(57, shadow, 0, 0, 0, 0, 0); call(57, space, 0, 0, 0, 0, 0);
    if (committed) { call(57, control, 0, 0, 0, 0, 0); return -1; }
    return control;
}

/** Exercise a real sysfs inode with the selected app's exact UID, groups and SELinux identity. */
static long sysfs_main(long identity_pid, const char *kind)
{
    int family = same(kind, "family", 7), gpu = same(kind, "gpu", 4);
    check((family || gpu) && identity_from(identity_pid), "capture_real_application_identity");
    if (failures) return 1;
    fixture = family ? "/sys/devices/soc0/family" : "/sys/class/kgsl/kgsl-3d0/gpu_model";
    const char *bytes = family ? "HiSilicon\n" : "NA_GPU_TEST\n";
    usize length = family ? 10 : 12;
    long source = open_read(fixture);
    check(source >= 0, "open_original_sysfs_inode");
    if (source < 0) return 1;
    struct child target = spawn(1, test_uid), other = spawn(1, test_uid);
    struct sample before = {0}, after = {0}, unchanged = {0}, restored = {0};
    check(sample_child(target, &before) && before.count > 0, "real_app_identity_can_read_original_sysfs");
    check(before.uid == test_uid && before.gid == test_gid && before.group_count == test_group_count &&
          same(before.groups, test_groups, test_group_count * sizeof(unsigned int)) &&
          same(before.context, test_context, sizeof(test_context)), "exact_uid_groups_and_selinux_identity");
    check(before.filesystem.type == 0x62656572, "original_is_real_sysfs");
    long control = publish(target, source, bytes, length);
    check(sample_child(target, &after) && after.count == (long)length && same(after.bytes, bytes, length),
          "sysfs_target_read_returns_registered_bytes");
    check(before.count > 0 && sample_child(other, &unchanged) && unchanged.count == before.count && same(unchanged.bytes, before.bytes, before.count),
          "sysfs_unconfigured_application_identity_unchanged");
    check(after.metadata.ino == before.metadata.ino && after.metadata.dev == before.metadata.dev &&
          after.metadata.mode == before.metadata.mode && after.metadata.uid == before.metadata.uid &&
          after.metadata.gid == before.metadata.gid && after.metadata.size == before.metadata.size,
          "sysfs_original_inode_mode_owner_size");
    check(after.filesystem.type == before.filesystem.type && same(after.path, before.path, sizeof(before.path)),
          "sysfs_original_filesystem_and_fd_path");
    check(after.label_count == before.label_count && same(after.label, before.label, sizeof(before.label)),
          "sysfs_original_selinux_label");
    check(after.map_error == before.map_error && after.map_error < 0, "sysfs_original_mmap_rejection");
    check(after.mount_lines > 0 && after.mount_lines == before.mount_lines, "sysfs_no_added_mounts");
    struct na_file_view_status health = {0};
    check(control >= 0 && !call(29, control, NA_FILE_VIEW_STATUS, (long)&health, 0, 0, 0) &&
          !health.missed_opens && !health.failed_opens, "sysfs_no_missed_or_failed_opens");
    if (control >= 0) call(57, control, 0, 0, 0, 0, 0);
    check(before.count > 0 && sample_child(target, &restored) && restored.count == before.count && same(restored.bytes, before.bytes, before.count),
          "sysfs_original_read_restored_after_control_close");
    finish(target); finish(other); call(57, source, 0, 0, 0, 0, 0);
    text(failures ? "RESULT FAIL\n" : "RESULT PASS\n");
    return failures ? 1 : 0;
}

/** Exercise GPU read denial in one disposable app scope without changing the original sysfs permissions. */
static long gpu_denial_main(long identity_pid)
{
    check(identity_from(identity_pid), "capture_real_application_identity");
    if (failures) return 1;
    fixture = "/sys/class/kgsl/kgsl-3d0/gpu_model";
    long source = open_read(fixture), control = open_read(control_device);
    check(source >= 0 && control >= 0, "open_original_gpu_and_privileged_control");
    if (source < 0 || control < 0) return 1;
    struct child target = spawn(1, test_uid), other = spawn(1, test_uid);
    struct sample before = {0}, denied = {0}, unchanged = {0}, restored = {0};
    check(sample_child(target, &before) && before.count > 0, "gpu_original_readable_before_denial");
    check(before.uid == test_uid && before.gid == test_gid && before.group_count == test_group_count &&
          same(before.groups, test_groups, test_group_count * sizeof(unsigned int)) &&
          same(before.context, test_context, sizeof(test_context)), "exact_uid_groups_and_selinux_identity");
    char path[80]; struct file_stat namespace_stat = {0};
    proc_path(path, target.pid, "/ns/mnt");
    long space = open_read(path);
    call(80, space, (long)&namespace_stat, 0, 0, 0, 0);
    struct na_file_view_target identity = {NA_FILE_VIEW_VERSION, target.pid, test_uid, space,
        start_ticks(target.pid), namespace_stat.ino, {0, 0}};
    check(space >= 0 && !call(29, control, NA_FILE_VIEW_BIND, (long)&identity, 0, 0, 0), "bind_exact_denial_target");
    struct na_file_view_rule rule = {NA_FILE_VIEW_VERSION, source, -1, 0}, invalid = rule;
    invalid.replacement_fd = source;
    check(call(29, control, NA_FILE_VIEW_DENY_READ, (long)&invalid, 0, 0, 0) == -22, "deny_rejects_replacement_descriptor");
    invalid = rule; invalid.reserved = 1;
    check(call(29, control, NA_FILE_VIEW_DENY_READ, (long)&invalid, 0, 0, 0) == -22, "deny_rejects_reserved_flags");
    invalid = rule; invalid.original_fd = -1;
    check(call(29, control, NA_FILE_VIEW_DENY_READ, (long)&invalid, 0, 0, 0) == -9, "deny_rejects_bad_original_descriptor");
    long proc_source = open_read("/proc/cpuinfo");
    invalid.original_fd = proc_source;
    check(proc_source >= 0 && call(29, control, NA_FILE_VIEW_DENY_READ, (long)&invalid, 0, 0, 0) == -22,
          "deny_rejects_procfs_preserves_cpu_path");
    if (proc_source >= 0) call(57, proc_source, 0, 0, 0, 0, 0);
    long memory = call(279, (long)"na-deny-test", 1, 0, 0, 0, 0);
    invalid.original_fd = memory;
    check(memory >= 0 && call(29, control, NA_FILE_VIEW_DENY_READ, (long)&invalid, 0, 0, 0) == -22,
          "deny_rejects_tmpfs_preserves_property_views");
    if (memory >= 0) call(57, memory, 0, 0, 0, 0, 0);
    long added = call(29, control, NA_FILE_VIEW_DENY_READ, (long)&rule, 0, 0, 0);
    check(!added, "stage_sysfs_denial_without_replacement");
    check(call(29, control, NA_FILE_VIEW_DENY_READ, (long)&rule, 0, 0, 0) == -17, "deny_rejects_duplicate_inode");
    check(!added && !call(29, control, NA_FILE_VIEW_COMMIT, 0, 0, 0, 0), "commit_gpu_denial");
    for (int attempt = 0; attempt < 3; ++attempt)
        check(sample_child(target, &denied) && denied.count == -13, "gpu_target_open_returns_eacces");
    check(denied.mount_lines > 0 && denied.mount_lines == before.mount_lines, "denial_adds_no_mounts");
    check(sample_child(other, &unchanged) && unchanged.count == before.count && same(unchanged.bytes, before.bytes, before.count),
          "unconfigured_same_uid_keeps_gpu_readable");
    struct child wrong_uid = spawn_peer(target.pid, test_uid + 1), descendant = spawn_peer(target.pid, test_uid);
    check(sample_child(wrong_uid, &unchanged) && unchanged.count == before.count && same(unchanged.bytes, before.bytes, before.count),
          "same_namespace_other_uid_keeps_gpu_readable");
    check(sample_child(descendant, &denied) && denied.count == -13, "same_scope_child_gpu_read_is_denied");
    char original_bytes[16];
    check(read_text(fixture, original_bytes, sizeof(original_bytes)) == before.count && same(original_bytes, before.bytes, before.count),
          "privileged_original_gpu_read_unchanged");
    struct na_file_view_status health = {0};
    check(!call(29, control, NA_FILE_VIEW_STATUS, (long)&health, 0, 0, 0) && health.active && health.rules == 1 &&
          !health.missed_opens && !health.failed_opens, "expected_eacces_keeps_backend_healthy");
    call(57, control, 0, 0, 0, 0, 0);
    check(sample_child(target, &restored) && restored.count == before.count && same(restored.bytes, before.bytes, before.count),
          "closing_control_restores_gpu_read");
    check(restored.metadata.ino == before.metadata.ino && restored.metadata.mode == before.metadata.mode &&
          restored.label_count == before.label_count && same(restored.label, before.label, sizeof(before.label)),
          "original_gpu_inode_permissions_and_selinux_unchanged");
    finish(target); finish(other); finish(wrong_uid); finish(descendant);
    call(57, space, 0, 0, 0, 0, 0); call(57, source, 0, 0, 0, 0, 0);
    text(failures ? "RESULT FAIL\n" : "RESULT PASS\n");
    return failures ? 1 : 0;
}

/** Run an actual two-profile differential on the supplied installation paths; missing backends fail. */
long na_main(unsigned long *stack)
{
    long argc = stack[0];
    const char **arguments = (const char **)&stack[1];
    if (argc >= 4 && same(arguments[1], "--paths", 8)) {
        control_device = arguments[2];
        fixture = arguments[3];
        arguments += 3;
        argc -= 3;
    }
    _Static_assert(sizeof(struct file_stat) == 128, "arm64 stat ABI");
    _Static_assert(sizeof(struct na_file_view_target) == 40, "target ABI");
    _Static_assert(sizeof(struct na_file_view_rule) == 16, "rule ABI");
    _Static_assert(sizeof(struct na_file_view_status) == 32, "status ABI");
    long available = open_read(control_device);
    check(available >= 0, "file_view_backend_present");
    if (available < 0) return 1;
    call(57, available, 0, 0, 0, 0, 0);
    if (argc == 3) {
        const char *pid = arguments[1];
        long identity_pid = decimal(&pid);
        if (*pid || identity_pid <= 0) return 2;
        if (same(arguments[2], "gpu-deny", 9)) return gpu_denial_main(identity_pid);
        return sysfs_main(identity_pid, arguments[2]);
    }
    long file = call(56, -100, (long)fixture, 0x80000 | 0x40 | 0x80 | 2, 0444, 0, 0);
    check(file >= 0, "exclusive_disposable_fixture");
    if (file < 0) return 1;
    call(64, file, (long)original, 12, 0, 0, 0);
    struct child a = spawn(1, 12345), b = spawn(1, 12345), other = spawn(1, 12345);
    check(a.pid > 0 && b.pid > 0 && other.pid > 0, "isolated_unprivileged_children");
    struct sample before = {0}, after_a = {0}, after_b = {0}, untouched = {0}, cleared = {0};
    check(sample_child(a, &before) && before.count == 12 && same(before.bytes, original, 12), "original_before_commit");
    long control_a = publish(a, file, replacement, 12), control_b = publish(b, file, second, 12);
    check(sample_child(a, &after_a) && after_a.count == 12 && same(after_a.bytes, replacement, 12), "target_direct_syscall_read");
    check(!after_a.map_error && same(after_a.mapped, replacement, 12), "target_mmap_matches_read");
    check(sample_child(b, &after_b) && same(after_b.bytes, second, 12) && same(after_b.mapped, second, 12), "separate_profile_same_uid");
    check(sample_child(other, &untouched) && same(untouched.bytes, original, 12), "unconfigured_same_uid_namespace_original");
    check(after_a.metadata.ino == before.metadata.ino && after_a.metadata.dev == before.metadata.dev &&
          after_a.metadata.mode == before.metadata.mode && after_a.metadata.size == before.metadata.size &&
          after_a.metadata.uid == before.metadata.uid && after_a.metadata.gid == before.metadata.gid,
          "original_inode_mode_owner_size");
    check(after_a.filesystem.type == before.filesystem.type, "original_filesystem_type");
    check(same(after_a.path, before.path, sizeof(before.path)), "original_fd_path");
    check(after_a.mount_lines > 0 && after_a.mount_lines == before.mount_lines, "no_added_namespace_mounts");
    struct child wrong_uid = spawn_peer(a.pid, 12346), descendant = spawn_peer(b.pid, 12345);
    struct sample peer = {0};
    check(sample_child(wrong_uid, &peer) && same(peer.bytes, original, 12), "same_namespace_wrong_uid_original");
    check(sample_child(descendant, &peer) && same(peer.bytes, second, 12), "same_namespace_child_view");
    check(control_a >= 0 && rejects_transferred_control(control_a), "reject_transferred_control_nonroot_ioctl");
    check(command_child(a, 'h', &peer) && peer.count >= 0 && !peer.map_error, "hold_fd_and_unfaulted_mapping");
    struct na_file_view_status health = {0};
    check(control_a >= 0 && !call(29, control_a, NA_FILE_VIEW_STATUS, (long)&health, 0, 0, 0) &&
          health.version == 1 && health.active == 1 && health.rules == 1 &&
          !health.missed_opens && !health.failed_opens, "no_missed_or_failed_view_opens");
    if (control_a >= 0) call(57, control_a, 0, 0, 0, 0, 0);
    check(sample_child(a, &cleared) && same(cleared.bytes, original, 12), "close_control_retires_new_views");
    check(command_child(a, 'k', &peer) && same(peer.bytes, replacement, 12) && same(peer.mapped, replacement, 12),
          "old_fd_and_mapping_safe_after_control_close");
    finish(b);
    check(control_b >= 0 && !call(29, control_b, NA_FILE_VIEW_STATUS, (long)&health, 0, 0, 0) && !health.active,
          "owner_exit_marks_control_inactive_for_companion_cleanup");
    check(sample_child(descendant, &peer) && same(peer.bytes, original, 12), "owner_exit_retires_descendant_new_opens");
    if (control_b >= 0) call(57, control_b, 0, 0, 0, 0, 0);
    finish(a); finish(other); finish(wrong_uid); finish(descendant);
    call(57, file, 0, 0, 0, 0, 0); call(35, -100, (long)fixture, 0, 0, 0, 0);
    text(failures ? "RESULT FAIL\n" : "RESULT PASS\n");
    return failures ? 1 : 0;
}

/** Enter without a libc startup object and preserve the probe's exit status. */
__attribute__((naked, noreturn)) void _start(void)
{
    __asm__ volatile("mov x0, sp\nbl na_main\nmov x8, #94\nsvc #0\n");
}
